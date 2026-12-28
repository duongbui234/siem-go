package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Hỏi lại nhà cung cấp về người đang có phiên (LLD 10 mục 3.7, INV-09). Không có việc nền nào: câu tra phiên báo người
// đó đã tới lúc bị hỏi, một yêu cầu giành lượt bằng một UPDATE, và chính nó gọi nhà cung cấp. Người không mở trang nào
// thì không bị hỏi, và cũng không cần: phiên của họ không ai dùng, còn khoá API có quy tắc riêng (KeyIdleLimit).
//
// Refresh token là của NGƯỜI, không phải của phiên: lần đăng nhập mới nhất ghi đè token. Có nhà cung cấp (Dex) huỷ
// token cũ khi người đó đăng nhập lần nữa; giữ mỗi phiên một token thì mở web bằng điện thoại là 15 phút sau máy tính
// bị đá ra.

const (
	// RefreshEvery là quãng giữa hai lần hỏi nhà cung cấp về một người.
	RefreshEvery = 15 * time.Minute
	// refreshRetry là quãng chờ khi không hỏi được.
	refreshRetry = time.Minute
	// refreshTimeout là hạn một lần gọi nhà cung cấp; refreshBudget thêm phần ghi kết quả.
	refreshTimeout = 5 * time.Second
	refreshBudget  = refreshTimeout + afterRefresh
	// afterRefresh là hạn cho việc PostgreSQL sau lần gọi: ghi kết quả, đọc lại phiên.
	afterRefresh = 5 * time.Second
	// unrefreshedLife là hạn phiên khi nhà cung cấp không cấp refresh token: không hỏi lại được thì phiên phải ngắn.
	unrefreshedLife = time.Hour
	// KeyIdleLimit là quãng không thấy một người đã nối mà quá đó khoá API của họ ngừng: khoá không đăng nhập, nên đây
	// là cách duy nhất để khoá của người đã nghỉ tự chết.
	KeyIdleLimit = 30 * 24 * time.Hour
	// KeyIdleWarning là quãng trước khi khoá ngừng mà jobs bắt đầu nhắc.
	KeyIdleWarning = 7 * 24 * time.Hour
	// bindRefresh gắn ô niêm của refresh token với việc dùng nó, cùng mã người.
	bindRefresh = "oidc-refresh"
)

// RefreshResult là kết quả một lần hỏi lại, cũng là nhãn của số đo siem_oidc_refresh_total.
type RefreshResult string

// Ba kết quả của một lần hỏi lại.
const (
	RefreshOK          RefreshResult = "ok"
	RefreshRejected    RefreshResult = "rejected"    // nhà cung cấp từ chối: mọi phiên của người đó đã đóng
	RefreshUnavailable RefreshResult = "unavailable" // chưa biết: phiên giữ nguyên, hỏi lại sau một phút
)

// RefreshReport nhận kết quả mỗi lần hỏi lại, để app đếm và ghi log; auth không có logger. err nil khi ok, và không
// bao giờ chứa token. Gọi từ goroutine của yêu cầu, nên phải trả nhanh.
type RefreshReport func(ctx context.Context, result RefreshResult, login string, err error)

// OnRefresh nối f vào mỗi lần hỏi lại.
func OnRefresh(f RefreshReport) Option { return func(a *Authenticator) { a.report = f } }

// turn là một lượt hỏi lại vừa giành được: người nào, đang nối với ai, và ô niêm của token sẽ dùng. Mọi câu ghi kết quả
// đều đòi ô niêm trong bảng vẫn là sealed: người đó đăng nhập lại trong lúc đang hỏi thì token mới thắng, và kết quả cũ
// bị bỏ, kể cả khi nó là "từ chối".
type turn struct {
	userID                 uuid.UUID
	login, issuer, subject string
	sealed                 []byte
}

// sealRefresh niêm token cho người userID bằng khoá bản cài: bản sao database không kèm khoá thì không dùng được token,
// và ô niêm của người này không mở được cho người khác.
func (a *Authenticator) sealRefresh(userID uuid.UUID, token logging.Secret) []byte {
	return a.key.Seal([]byte(token.Reveal()), bindRefresh, userID.String())
}

// queueRefresh thêm vào batch câu cất token đã niêm của người userID và hẹn lần hỏi kế.
func queueRefresh(batch *pgx.Batch, userID string, sealed []byte) {
	batch.Queue("UPDATE siem.users SET oidc_refresh_token = $2, oidc_refresh_at = now() + $3::interval WHERE user_id = $1",
		userID, sealed, RefreshEvery)
}

// recheck hỏi nhà cung cấp về người userID nếu tới lúc và chưa ai giành lượt. Thắng thì chặn tới khi nhà cung cấp trả
// lời, tối đa refreshTimeout; thua thì trả ngay, người đó đi tiếp bằng quyền đang có. Lỗi chỉ là lỗi của PostgreSQL:
// nhà cung cấp hỏng không làm hỏng yêu cầu.
//
// Không dùng hạn của yêu cầu: người dùng đóng tab đúng lúc nhà cung cấp vừa xoay token thì token mới mất theo, và lần
// hỏi sau họ bị đá ra oan.
func (a *Authenticator) recheck(ctx context.Context, userID uuid.UUID) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshBudget)
	defer cancel()
	t, won, err := a.claimRefresh(ctx, userID)
	if err != nil || !won {
		return err
	}
	token, err := a.key.Open(t.sealed, bindRefresh, userID.String())
	if err != nil {
		// Khoá bản cài đã đổi, hay ô bị sửa tay. Đăng nhập lại là ghi đè nó.
		return a.postpone(ctx, t, "", fmt.Errorf("open the stored refresh token: %w", err))
	}
	call, done := context.WithTimeout(ctx, refreshTimeout)
	claims, err := a.sso.provider.Refresh(call, logging.Secret(token))
	done()
	switch {
	case errors.Is(err, ErrRefreshRejected):
		return a.endAccess(ctx, t, "refresh_rejected", err)
	case err != nil:
		return a.postpone(ctx, t, claims.RefreshToken, err)
	case claims.Subject != "" && (claims.Issuer != t.issuer || claims.Subject != t.subject):
		// Token của người này mà ra danh tính khác: không có đường bình thường nào tới đây, nên không tin nữa.
		return a.endAccess(ctx, t, "subject_changed", errors.New("the refreshed ID token names another identity"))
	}
	return a.renew(ctx, t, claims)
}

// claimRefresh giành lượt hỏi người userID bằng một câu: trong mọi phiên và mọi bản api cùng thấy đã tới giờ, đúng một
// cái sửa được dòng. Lượt kế được hẹn ngay tại đây, nên tiến trình chết giữa chừng chỉ làm lỡ một lượt.
func (a *Authenticator) claimRefresh(ctx context.Context, userID uuid.UUID) (t turn, won bool, err error) {
	rows, err := a.db.Query(ctx, `UPDATE siem.users SET oidc_refresh_at = now() + $2::interval
		WHERE user_id = $1 AND oidc_refresh_at <= now() AND oidc_refresh_token IS NOT NULL AND disabled_at IS NULL
		RETURNING login, oidc_issuer, oidc_subject, oidc_refresh_token`, userID, RefreshEvery)
	if err != nil {
		return turn{}, false, fmt.Errorf("claim the refresh: %w", err)
	}
	t.userID = userID
	_, err = pgx.ForEachRow(rows, []any{&t.login, &t.issuer, &t.subject, &t.sealed}, func() error { won = true; return nil })
	if err != nil {
		return turn{}, false, fmt.Errorf("claim the refresh: %w", err)
	}
	return t, won, nil
}

// renew ghi một lần hỏi thành công, trong một giao dịch: cất token mới, ghi giờ thấy người đó, và đổi vai trò theo
// nhóm khi role_map khai và câu trả lời có claim nhóm. Không nhóm nào khớp nữa thì đóng mọi phiên. Không có claim nhóm
// thì giữ vai trò: nhiều nhà cung cấp không gửi lại claim ở lượt làm mới, và coi đó là "không còn nhóm" sẽ đá mọi người
// ra.
func (a *Authenticator) renew(ctx context.Context, t turn, claims ProviderClaims) error {
	var sealed []byte // nil: nhà cung cấp không xoay, giữ token cũ
	if claims.RefreshToken != "" {
		sealed = a.sealRefresh(t.userID, claims.RefreshToken)
	}
	var lost, replaced bool
	err := pgdb.Transact(ctx, a.db, func(tx pgx.Tx) error {
		var role string
		row := tx.QueryRow(ctx, "SELECT role_id FROM siem.users WHERE user_id = $1 AND oidc_refresh_token = $2 FOR UPDATE",
			t.userID, t.sealed)
		switch err := row.Scan(&role); {
		case errors.Is(err, pgx.ErrNoRows):
			replaced = true
			return nil
		case err != nil:
			return fmt.Errorf("read the user: %w", err)
		}
		var changed *audit.Entry
		if len(a.sso.rules) > 0 && claims.HasGroups {
			next, mapped := roleFor(a.sso.rules, claims.Groups)
			if !mapped {
				lost = true
				return nil
			}
			if next != role {
				if _, err := tx.Exec(ctx, "UPDATE siem.users SET role_id = $2 WHERE user_id = $1", t.userID, next); err != nil {
					return roleError(err)
				}
				changed = &audit.Entry{
					Actor: oidcActor, Action: ActionUserRole, Object: t.login, Result: audit.OK,
					Detail: map[string]string{"from": role, "to": next},
				}
			}
		}
		_, err := tx.Exec(ctx, `UPDATE siem.users SET oidc_refresh_token = coalesce($2, oidc_refresh_token), last_login_at = now()
			WHERE user_id = $1`, t.userID, sealed)
		if err != nil {
			return fmt.Errorf("store the refresh token: %w", err)
		}
		if changed == nil {
			return nil
		}
		return audit.Append(ctx, tx, *changed) // sau cùng: từ lúc này mọi giao dịch kiểm toán khác phải chờ
	})
	why, refused := errors.AsType[refusal](err)
	switch {
	case refused:
		// role_map viết sai tên vai trò: lỗi cấu hình đụng mọi người, nên giữ phiên và báo, như một lần không hỏi được.
		return a.postpone(ctx, t, claims.RefreshToken, why)
	case err != nil:
		return fmt.Errorf("record the refresh: %w", err)
	case lost:
		return a.endAccess(ctx, t, "no_role_for_groups", errors.New("none of the groups has a role"))
	case replaced:
		return nil
	}
	a.reported(ctx, RefreshOK, t.login, nil)
	return nil
}

// endAccess xoá token, đóng mọi phiên và bước chờ của người trong t, và ghi kiểm toán với lý do reason, cùng một giao
// dịch. Người đó vừa đăng nhập lại (token trong bảng đã khác) thì không làm gì. Khoá API không đóng ở đây: chúng theo
// quy tắc vắng KeyIdleLimit.
func (a *Authenticator) endAccess(ctx context.Context, t turn, reason string, cause error) error {
	closed := false
	err := audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(ctx, `UPDATE siem.users SET oidc_refresh_token = NULL, oidc_refresh_at = NULL
			WHERE user_id = $1 AND oidc_refresh_token = $2`, t.userID, t.sealed)
		if err != nil {
			return audit.Entry{}, fmt.Errorf("drop the refresh token: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, audit.ErrNoChange
		}
		if err := endSessions(ctx, tx, t.login); err != nil {
			return audit.Entry{}, err
		}
		closed = true
		return audit.Entry{
			Actor: oidcActor, Action: ActionOIDC, Object: t.login, Result: audit.Denied,
			Detail: map[string]string{"reason": reason},
		}, nil
	})
	if err != nil {
		return fmt.Errorf("end the sessions of a refused identity: %w", err)
	}
	if closed {
		a.reported(ctx, RefreshRejected, t.login, cause)
	}
	return nil
}

// postpone giữ phiên và hẹn hỏi lại sau refreshRetry. next khác rỗng là token nhà cung cấp đã xoay dù phần còn lại của
// câu trả lời không dùng được: phải cất, vì token cũ đã chết. Đóng phiên ở đây thì nhà cung cấp chết hay một
// client_secret sai đá mọi người ra.
func (a *Authenticator) postpone(ctx context.Context, t turn, next logging.Secret, cause error) error {
	var sealed []byte
	if next != "" {
		sealed = a.sealRefresh(t.userID, next)
	}
	err := a.exec(ctx, `UPDATE siem.users SET oidc_refresh_at = now() + $3::interval,
		oidc_refresh_token = coalesce($4, oidc_refresh_token) WHERE user_id = $1 AND oidc_refresh_token = $2`,
		t.userID, t.sealed, refreshRetry, sealed)
	if err != nil {
		return fmt.Errorf("postpone the refresh: %w", err)
	}
	a.reported(ctx, RefreshUnavailable, t.login, cause)
	return nil
}

// reported gọi RefreshReport nếu có.
func (a *Authenticator) reported(ctx context.Context, result RefreshResult, login string, err error) {
	if a.report != nil {
		a.report(ctx, result, login, err)
	}
}
