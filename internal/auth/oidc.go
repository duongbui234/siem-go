package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Đăng nhập qua một nhà cung cấp OIDC (LLD 10 mục 3.5, 3.6). Một lượt đi qua hai yêu cầu: StartOIDC ghi một dòng vào
// siem.oidc_flows rồi đưa trình duyệt sang nhà cung cấp; FinishOIDC nhận trình duyệt quay về, dùng dòng đó đúng một
// lần, đổi mã lấy ID token, nhận ra người và đòi lớp thứ hai nếu cần. Phần nói chuyện với nhà cung cấp nằm sau interface Provider
// (oidcclient), nên ở đây không có HTTP và không có chữ ký.
//
// Người được nhận theo cặp (iss, sub) của ID token, không bao giờ theo tên hay email: hai người khác nhau có thể mang
// cùng một email qua thời gian, còn sub thì nhà cung cấp không cấp lại.

const (
	// FlowLifetime là hạn của một lượt đăng nhập: đủ để gõ mật khẩu và mã ở nhà cung cấp.
	FlowLifetime = 10 * time.Minute
	// maxFlows là số lượt đang chờ của cả bản cài. /login/oidc ai cũng gọi được, nên bảng phải có trần.
	maxFlows = 10_000
	// maxProviderText là số byte tối đa của một chữ do nhà cung cấp đưa mà vào kiểm toán.
	maxProviderText = 255

	// ActionOIDC là tên trong kiểm toán của một lượt đăng nhập qua nhà cung cấp.
	ActionOIDC = "auth.oidc"
	// oidcActor là người làm của thay đổi do nhà cung cấp gây ra: tạo người, đổi vai trò.
	oidcActor = "oidc"
)

var (
	// ErrNoProvider là bản cài không bật OIDC.
	ErrNoProvider = errors.New("single sign-on is not configured")
	// ErrProviderUnreachable là không hỏi được nhà cung cấp: mạng, chứng chỉ, lỗi 5xx hay quá hạn chờ. Thử lại sau.
	ErrProviderUnreachable = errors.New("the identity provider cannot be reached")
	// ErrProviderRefused là câu trả lời của nhà cung cấp không được nhận: mã đăng nhập bị từ chối, hay ID token sai
	// chữ ký, sai nơi cấp, sai người nhận, sai nonce hay thiếu sub.
	ErrProviderRefused = errors.New("the identity provider's answer was refused")
	// ErrTokenTime là ID token chưa tới hạn dùng hay đã hết hạn theo giờ máy này: hai máy lệch giờ.
	ErrTokenTime = errors.New("the ID token is not valid at this server's time")
	// ErrNoAccess là danh tính hợp lệ nhưng không được vào đây. Lý do nằm ở kiểm toán, không ở câu trả lời.
	ErrNoAccess = errors.New("this identity has no access here")
	// ErrNoFlow là không có lượt đăng nhập nào khớp: hết hạn, đã dùng, hay bắt đầu ở trình duyệt khác.
	ErrNoFlow = errors.New("this sign-in is no longer valid")
	// ErrRefreshRejected là nhà cung cấp nói refresh token không còn giá trị: người đó bị khoá, bị gỡ, hay đã đăng xuất
	// ở đó. Khác với mọi lỗi không hỏi được: chỉ lỗi này đóng phiên.
	ErrRefreshRejected = errors.New("the identity provider rejected the refresh token")
)

// ProviderClaims là những gì siem-go lấy từ một ID token ĐÃ KIỂM. Provider chịu trách nhiệm mọi phép kiểm chữ ký,
// nơi cấp, người nhận, hạn và nonce; ai cầm struct này là tin được nó.
type ProviderClaims struct {
	Issuer, Subject string
	Username        string // preferred_username; rỗng khi nhà cung cấp không gửi
	Email           string
	Groups          []string
	HasGroups       bool     // token có claim nhóm, kể cả rỗng; không có khác với có mà không nhóm nào
	AMR             []string // cách người đó chứng minh mình ở nhà cung cấp (RFC 8176); có thể rỗng
	RefreshToken    logging.Secret
}

// Provider là nhà cung cấp OIDC nhìn từ auth. *oidcclient.Client cài nó; bài thử dùng bản giả. Dùng đồng thời được.
type Provider interface {
	// AuthURL trả địa chỉ đăng nhập ở nhà cung cấp cho một lượt có state, nonce và verifier PKCE này. Lỗi bọc
	// ErrProviderUnreachable khi chưa đọc được cấu hình của nhà cung cấp.
	AuthURL(ctx context.Context, state, nonce, verifier string) (string, error)
	// Exchange đổi mã lấy ID token, kiểm nó (nonce phải đúng) và trả claim. Lỗi bọc ErrProviderUnreachable,
	// ErrProviderRefused hay ErrTokenTime.
	Exchange(ctx context.Context, code logging.Secret, nonce, verifier string) (ProviderClaims, error)
	// Refresh đổi refresh token lấy claim mới. Subject rỗng là câu trả lời không kèm ID token. RefreshToken của kết quả
	// là token phải cất từ nay (rỗng là giữ token cũ), và có giá trị kể cả khi hàm trả lỗi khác ErrRefreshRejected.
	// Lỗi ErrRefreshRejected là nhà cung cấp từ chối; mọi lỗi khác là chưa biết.
	Refresh(ctx context.Context, token logging.Secret) (ProviderClaims, error)
}

// RoleRule là một dòng của oidc.role_map: ai thuộc nhóm Group thì mang vai trò Role.
type RoleRule struct{ Group, Role string }

// singleSignOn là phần của Authenticator chỉ có khi OIDC bật.
type singleSignOn struct {
	provider Provider
	rules    []RoleRule
	starts   *AddressLimiter // số lượt bắt đầu theo địa chỉ; bộ riêng, không chung với số lần sai mật khẩu
}

// Option chỉnh một Authenticator lúc dựng.
type Option func(*Authenticator)

// WithOIDC bật đăng nhập qua p; rules đổi nhóm thành vai trò (dòng đầu khớp thắng), rỗng là nhà cung cấp không quyết
// vai trò.
func WithOIDC(p Provider, rules []RoleRule) Option {
	return func(a *Authenticator) {
		a.sso = &singleSignOn{provider: p, rules: slices.Clone(rules), starts: newStartLimiter()}
	}
}

// OIDCEnabled cho biết Authenticator này có đăng nhập qua nhà cung cấp không.
func (a *Authenticator) OIDCEnabled() bool { return a.sso != nil }

// OIDCStart là một lượt đăng nhập vừa bắt đầu.
type OIDCStart struct {
	URL     string         // trang đăng nhập ở nhà cung cấp
	Browser logging.Secret // giữ trong cookie của trình duyệt này; FinishOIDC đòi lại đúng nó
}

// StartOIDC bắt đầu một lượt đăng nhập từ from, sẽ quay về next. Sinh state, nonce, verifier PKCE và bí mật trình
// duyệt, mỗi thứ 256 bit, ghi một dòng sống FlowLifetime. Hỏi địa chỉ của nhà cung cấp TRƯỚC khi ghi, để nhà cung cấp
// chết không làm đầy bảng.
//
// Lỗi: ErrNoProvider, *ThrottledError (địa chỉ này đã bắt đầu quá nhiều lượt), ErrBusy (cả bản cài đang có quá nhiều
// lượt chờ), ErrProviderUnreachable, hay lỗi của PostgreSQL. Chặn tới khi xong hay ctx huỷ.
func (a *Authenticator) StartOIDC(ctx context.Context, next string, from Origin) (OIDCStart, error) {
	if a.sso == nil {
		return OIDCStart{}, ErrNoProvider
	}
	// Mọi lượt đều được tính, không trả lại: lượt nào cũng ghi một dòng hay gọi ra nhà cung cấp.
	if _, wait := a.sso.starts.Take(from.ClientIP); wait > 0 {
		return OIDCStart{}, &ThrottledError{Wait: wait}
	}
	state, nonce, verifier, browser := newSecret(), newSecret(), newSecret(), newSecret()
	url, err := a.sso.provider.AuthURL(ctx, state.Reveal(), nonce.Reveal(), verifier.Reveal())
	if err != nil {
		return OIDCStart{}, err
	}
	stateSum, browserSum := sha256.Sum256([]byte(state.Reveal())), sha256.Sum256([]byte(browser.Reveal()))
	// Một câu làm ba việc: dọn lượt hết hạn, đếm lượt còn sống, ghi lượt mới. Hai yêu cầu cùng lúc có thể cùng thấy
	// còn một chỗ và vượt trần vài dòng; trần này để chặn bảng phình, không cần đúng từng dòng.
	rows, err := a.db.Query(ctx, `WITH pruned AS (DELETE FROM siem.oidc_flows WHERE expires_at <= now())
		INSERT INTO siem.oidc_flows (state_sha256, browser_sha256, nonce, verifier, next_path, expires_at)
		SELECT $1, $2, $3, $4, $5, now() + $6::interval
		WHERE (SELECT count(*) FROM siem.oidc_flows WHERE expires_at > now()) < $7
		RETURNING true`,
		stateSum[:], browserSum[:], nonce.Reveal(), verifier.Reveal(), keepNext(next), FlowLifetime, maxFlows)
	if err != nil {
		return OIDCStart{}, fmt.Errorf("record the sign-in: %w", err)
	}
	recorded := false
	var ok bool
	if _, err := pgx.ForEachRow(rows, []any{&ok}, func() error { recorded = true; return nil }); err != nil {
		return OIDCStart{}, fmt.Errorf("record the sign-in: %w", err)
	}
	if !recorded {
		return OIDCStart{}, ErrBusy
	}
	return OIDCStart{URL: url, Browser: browser}, nil
}

// OIDCCallback là những gì trình duyệt mang về từ nhà cung cấp.
type OIDCCallback struct {
	State   logging.Secret
	Code    logging.Secret
	Error   string         // tham số error khi nhà cung cấp không cho đăng nhập; lúc đó không có Code
	Browser logging.Secret // cookie của lượt
}

// OIDCLogin là kết quả của một lượt quay về được nhận.
type OIDCLogin struct {
	SignIn
	Next string // đường đã đi cùng lượt; người gọi vẫn phải lọc (web.safeNext)
}

// flow là một dòng của siem.oidc_flows.
type flow struct {
	browser               []byte
	nonce, verifier, next string
}

// FinishOIDC nhận một lượt quay về: dùng lượt đúng một lần, đòi đúng trình duyệt đã bắt đầu nó, đổi mã, rồi nhận ra
// người. Kết quả là một phiên, hay một bước chờ mã (OIDCLogin.Pending) khi người đó có mã hai lớp mà nhà cung cấp
// không chứng họ đã qua hai lớp. Mọi lần bị từ chối để lại dòng kiểm toán "auth.oidc" có trần.
//
// Lỗi: ErrNoProvider, ErrNoFlow, ErrProviderUnreachable, ErrProviderRefused, ErrTokenTime, ErrNoAccess,
// pgdb.ErrCommitUnknown, hay lỗi của PostgreSQL. Chặn tới khi xong hay ctx huỷ.
func (a *Authenticator) FinishOIDC(ctx context.Context, back OIDCCallback, from Origin) (OIDCLogin, error) {
	if a.sso == nil {
		return OIDCLogin{}, ErrNoProvider
	}
	f, found, err := a.takeFlow(ctx, back.State)
	if err != nil {
		return OIDCLogin{}, err
	}
	// Lượt đã bị xoá ở trên dù cookie sai: một link quay về bị lộ chỉ thử được một lần.
	sum := sha256.Sum256([]byte(back.Browser.Reveal()))
	if !found || subtle.ConstantTimeCompare(sum[:], f.browser) != 1 {
		a.deniedOIDC(ctx, "flow", ProviderClaims{}, "no_such_sign_in", from)
		return OIDCLogin{}, ErrNoFlow
	}
	if back.Error != "" || back.Code == "" {
		a.deniedOIDC(ctx, "provider", ProviderClaims{}, "provider_error: "+clipText(back.Error), from)
		return OIDCLogin{}, ErrProviderRefused
	}
	claims, err := a.sso.provider.Exchange(ctx, back.Code, f.nonce, f.verifier)
	if err != nil {
		reason := "provider_unreachable"
		switch {
		case errors.Is(err, ErrTokenTime):
			reason = "token_time"
		case errors.Is(err, ErrProviderRefused):
			reason = "token_refused"
		}
		a.deniedOIDC(ctx, reason, ProviderClaims{}, reason, from)
		return OIDCLogin{}, err
	}
	in, err := a.enter(ctx, claims, f.next, from)
	if err != nil {
		if why, ok := errors.AsType[refusal](err); ok {
			a.deniedOIDC(ctx, claims.Issuer+"\x00"+claims.Subject, claims, why.reason, from)
		}
		return OIDCLogin{}, err
	}
	return OIDCLogin{SignIn: in, Next: f.next}, nil
}

// takeFlow xoá và trả lượt mang state; found false khi không có lượt còn hạn nào. Xoá và đọc trong một câu, nên hai
// yêu cầu cùng state thì đúng một cái lấy được.
func (a *Authenticator) takeFlow(ctx context.Context, state logging.Secret) (f flow, found bool, err error) {
	sum := sha256.Sum256([]byte(state.Reveal()))
	rows, err := a.db.Query(ctx, `DELETE FROM siem.oidc_flows WHERE state_sha256 = $1 AND expires_at > now()
		RETURNING browser_sha256, nonce, verifier, next_path`, sum[:])
	if err != nil {
		return flow{}, false, fmt.Errorf("read the sign-in: %w", err)
	}
	_, err = pgx.ForEachRow(rows, []any{&f.browser, &f.nonce, &f.verifier, &f.next},
		func() error { found = true; return nil })
	if err != nil {
		return flow{}, false, fmt.Errorf("read the sign-in: %w", err)
	}
	return f, found, nil
}

// refusal là một lời từ chối kèm mã lý do cho kiểm toán; trang chỉ nói "không có quyền vào".
type refusal struct{ reason string }

// Error cài error.
func (r refusal) Error() string { return "no access: " + r.reason }

// Unwrap để errors.Is(err, ErrNoAccess) đúng.
func (r refusal) Unwrap() error { return ErrNoAccess }

// deniedOIDC ghi một lượt bị từ chối, có trần. key gom các lần giống nhau lại: theo (iss, sub) khi đã biết người, để
// hai người khác nhau không bị gộp; theo loại lỗi khi chưa. Chi tiết mang subject để quản trị chép vào lệnh nối, và
// tên đề nghị để biết đó là ai. Không mang email, không mang token.
func (a *Authenticator) deniedOIDC(ctx context.Context, key string, c ProviderClaims, reason string, from Origin) {
	detail := map[string]string{"reason": reason}
	if c.Subject != "" {
		detail["subject"] = clipText(c.Subject)
		detail["username"] = clipText(loginFrom(c))
	}
	a.denials.Denied(ctx, "oidc\x00"+key, audit.Entry{
		Actor: "unknown", Action: ActionOIDC, Object: "unknown", ClientIP: from.ClientIP, RequestID: from.RequestID,
		Detail: detail,
	})
}

// clipText cắt một chữ từ bên ngoài cho vừa một ô kiểm toán: tối đa maxProviderText byte, UTF-8 đúng.
func clipText(s string) string {
	if len(s) > maxProviderText {
		s = s[:maxProviderText]
	}
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
}

// roleFor trả vai trò của dòng đầu tiên trong rules có nhóm mà groups chứa. So từng ký tự, không bỏ hoa thường: tên
// nhóm là của nhà cung cấp, và hai tên khác hoa thường có thể là hai nhóm.
func roleFor(rules []RoleRule, groups []string) (string, bool) {
	for _, r := range rules {
		if slices.Contains(groups, r.Group) {
			return r.Role, true
		}
	}
	return "", false
}

// loginFrom đề nghị tên đăng nhập cho một người mới: preferred_username, không có thì email; bỏ phần từ "@" (nhiều
// nhà cung cấp đặt cả địa chỉ làm tên), bỏ khoảng trắng hai đầu, chữ thường. Kết quả có thể không đúng mẫu tên; người
// gọi kiểm bằng CheckLogin. Không tự sửa ký tự lạ: tên bị sửa lặng lẽ là tên không ai nhận ra.
func loginFrom(c ProviderClaims) string {
	name := c.Username
	if strings.TrimSpace(name) == "" {
		name = c.Email
	}
	name, _, _ = strings.Cut(name, "@")
	return NormaliseLogin(name)
}

// linked là người đã gắn với một danh tính của nhà cung cấp.
type linked struct {
	id       uuid.UUID
	login    string
	role     string
	disabled bool
	totp     bool // đã đăng ký mã hai lớp của siem-go
}

// secondKinds là các giá trị amr (RFC 8176) chỉ một yếu tố khác mật khẩu: mã một lần, khoá phần cứng hay phần mềm,
// tin nhắn, vân tay, khuôn mặt, mống mắt, thẻ thông minh.
var secondKinds = []string{"otp", "hwk", "swk", "sms", "fpt", "face", "iris", "sc"}

// mfaTrusted cho biết amr của một ID token đã kiểm chứng người đó qua hai lớp ở nhà cung cấp: có "mfa", hay có "pwd"
// cùng một yếu tố khác loại. Một yếu tố khác đứng một mình không đủ: nó có thể là toàn bộ cách người đó đăng nhập.
// Không biết thì không tin (LLD 10 mục 3.6; Dex không gửi amr).
func mfaTrusted(amr []string) bool {
	if slices.Contains(amr, "mfa") {
		return true
	}
	return slices.Contains(amr, "pwd") && slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(secondKinds, m) })
}

// enter nhận ra người mang claims rồi tạo phiên, hay bước chờ mã, cho họ; mọi thứ trong một giao dịch cùng các dòng
// kiểm toán. Quy tắc nhận người:
//
//	có (iss, sub), đang khoá              → từ chối
//	role_map khai                         → claim nhóm thiếu hay không nhóm nào khớp: từ chối; khớp: mang vai trò đó
//	chưa có (iss, sub), role_map khai     → tạo người, tên từ loginFrom; trùng tên đã có: từ chối
//	chưa có (iss, sub), role_map trống    → từ chối: quản trị tạo người rồi nối
//
// Lớp thứ hai: amr được tin thì phiên đã qua hai lớp; không thì người có mã của siem-go nhận bước chờ mã, người chưa
// có nhận phiên chưa qua hai lớp (vai trò đòi mã thì họ bị giữ ở trang đăng ký).
//
// Nhà cung cấp đổi được vai trò của người đã nối, kể cả hạ quản trị cuối cùng: nó là nguồn sự thật về nhóm, còn đường
// vào khi nó sai là tài khoản khẩn cấp (không nối được) và siemctl. Lỗi: refusal, hay lỗi của PostgreSQL.
func (a *Authenticator) enter(ctx context.Context, c ProviderClaims, next string, from Origin) (SignIn, error) {
	var in SignIn
	if c.Issuer == "" || !validSubject(c.Subject) {
		return in, ErrProviderRefused
	}
	err := audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		in = SignIn{}
		person, found, err := findLinked(ctx, tx, c.Issuer, c.Subject)
		if err != nil {
			return audit.Entry{}, err
		}
		if found && person.disabled {
			return audit.Entry{}, refusal{"disabled"}
		}
		role, mapped := roleFor(a.sso.rules, c.Groups)
		switch {
		case len(a.sso.rules) == 0 && !found:
			return audit.Entry{}, refusal{"unknown_identity"}
		case len(a.sso.rules) > 0 && !c.HasGroups:
			return audit.Entry{}, refusal{"groups_claim_missing"}
		case len(a.sso.rules) > 0 && !mapped:
			return audit.Entry{}, refusal{"no_role_for_groups"}
		}

		var changes []audit.Entry
		change := func(action, object string, detail map[string]string) {
			changes = append(changes, audit.Entry{
				Actor: oidcActor, Action: action, Object: object, Result: audit.OK,
				ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: detail,
			})
		}
		switch {
		case !found:
			person, err = createLinked(ctx, tx, c, role)
			if err != nil {
				return audit.Entry{}, err
			}
			change(ActionUserCreate, person.login, map[string]string{"role": role, "subject": clipText(c.Subject)})
		case len(a.sso.rules) > 0 && role != person.role:
			if _, err := tx.Exec(ctx, "UPDATE siem.users SET role_id = $2 WHERE user_id = $1", person.id, role); err != nil {
				return audit.Entry{}, roleError(err)
			}
			change(ActionUserRole, person.login, map[string]string{"from": person.role, "to": role})
		}
		if found {
			// Mật khẩu đầu không dùng được nữa ở đây, mà cờ của nó thì giữ người ta ở trang đổi mật khẩu mãi.
			if err := dropFirstPassword(ctx, tx, person.id); err != nil {
				return audit.Entry{}, err
			}
		}

		// Refresh token cất niêm, gắn với người. Người phải gõ mã thì token đi theo bước chờ, chưa vào bảng người: chưa
		// qua đủ hai lớp thì lượt này chưa phải là lần đăng nhập mới nhất của ai.
		var refresh []byte
		if c.RefreshToken != "" {
			refresh = a.sealRefresh(person.id, c.RefreshToken)
		}
		trusted := mfaTrusted(c.AMR)
		entry := audit.Entry{
			Actor: person.login, Action: ActionOIDC, Object: person.login, Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
		}
		var batch pgx.Batch
		if person.totp && !trusted {
			// Chưa vào: giờ đăng nhập và phiên chỉ được ghi khi mã đúng (CompleteLogin).
			in.Pending = queueStep(&batch, person.id.String(), next, true, refresh)
			if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
				return audit.Entry{}, fmt.Errorf("record the login step: %w", err)
			}
			entry.Detail = map[string]string{"second_factor": "code_needed"}
		} else {
			batch.Queue("UPDATE siem.users SET last_login_at = now() WHERE user_id = $1", person.id)
			pruneSessions(&batch, person.id.String())
			second := noFactor
			if trusted {
				second = passedNow
				entry.Detail = map[string]string{"second_factor": "provider"}
			}
			// Không có refresh token thì không hỏi lại được: phiên ngắn, và token đang giữ của lần trước để nguyên.
			var until lifetime
			if refresh == nil {
				until.life = unrefreshedLife
			} else {
				queueRefresh(&batch, person.id.String(), refresh)
			}
			in.Session, err = addSession(ctx, tx, &batch, person.id.String(), from, second, until)
			if err != nil {
				return audit.Entry{}, err
			}
		}
		// Dòng kiểm toán đi sau cùng: từ lúc ghi nó, mọi giao dịch kiểm toán khác phải chờ.
		for _, e := range changes {
			if err := audit.Append(ctx, tx, e); err != nil {
				return audit.Entry{}, err
			}
		}
		return entry, nil
	})
	if err != nil {
		return SignIn{}, err
	}
	return in, nil
}

// validSubject cho biết sub có cất và so được không: không rỗng, tối đa maxProviderText byte, UTF-8 đúng, không NUL.
func validSubject(sub string) bool {
	return sub != "" && len(sub) <= maxProviderText && utf8.ValidString(sub) && !strings.ContainsRune(sub, 0)
}

// dropFirstPassword bỏ mật khẩu đầu mà người id chưa bao giờ đổi, cùng cờ phải đổi và hạn của nó. Nó do người khác đặt
// nên không được sống tiếp, và người vào qua nhà cung cấp không đổi được nó. Mật khẩu họ đã tự đặt thì giữ, cho lúc
// bản cài tắt OIDC.
func dropFirstPassword(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE siem.users SET password_hash = NULL, must_change_password = false, password_expires_at = NULL
		WHERE user_id = $1 AND must_change_password`, id)
	if err != nil {
		return fmt.Errorf("drop the first password: %w", err)
	}
	return nil
}

// findLinked đọc và khoá dòng người mang (issuer, subject). Khoá tới COMMIT, nên khoá người hay đổi vai trò chạy cùng
// lúc không chen vào giữa lúc kiểm và lúc tạo phiên.
func findLinked(ctx context.Context, tx pgx.Tx, issuer, subject string) (p linked, found bool, err error) {
	row := tx.QueryRow(ctx, `SELECT user_id, login, role_id, disabled_at IS NOT NULL, totp_secret IS NOT NULL FROM siem.users
		WHERE oidc_issuer = $1 AND oidc_subject = $2 FOR UPDATE`, issuer, subject)
	switch err := row.Scan(&p.id, &p.login, &p.role, &p.disabled, &p.totp); {
	case errors.Is(err, pgx.ErrNoRows):
		return linked{}, false, nil
	case err != nil:
		return linked{}, false, fmt.Errorf("find the linked user: %w", err)
	}
	return p, true, nil
}

// createLinked tạo người mới cho một danh tính chưa gặp, không có mật khẩu: họ chỉ vào được qua nhà cung cấp. Tên đã
// có người dùng thì từ chối chứ KHÔNG nối vào người đó: trùng tên không chứng minh được đó là cùng một người (T-53).
// Hai lượt đầu tiên của cùng một người chạy cùng lúc thì lượt sau cũng bị từ chối vì trùng; đăng nhập lại là được.
func createLinked(ctx context.Context, tx pgx.Tx, c ProviderClaims, role string) (linked, error) {
	login := loginFrom(c)
	if CheckLogin(login) != nil {
		return linked{}, refusal{"name_not_usable"}
	}
	id := uuid.New()
	tag, err := tx.Exec(ctx, `INSERT INTO siem.users (user_id, login, role_id, oidc_issuer, oidc_subject)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, id, login, role, c.Issuer, c.Subject)
	if err != nil {
		return linked{}, roleError(err)
	}
	if tag.RowsAffected() == 0 {
		return linked{}, refusal{"name_taken"}
	}
	return linked{id: id, login: login, role: role}, nil
}

// roleError đổi lỗi "không có vai trò đó" (role_map viết sai) thành lời từ chối có lý do; lỗi khác giữ nguyên.
func roleError(err error) error {
	if errors.Is(constraintError(err), ErrUnknownRole) {
		return refusal{"unknown_role_in_role_map"}
	}
	return fmt.Errorf("write the user: %w", err)
}
