package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Lớp thứ hai trên trang (LLD 10 mục 3.1): trang hỏi mã sau mật khẩu, trang đăng ký có mã QR, form gỡ mã. Luật nằm ở
// gói auth; tệp này chỉ đổi kết quả thành trang. Mã sáu số, mã khôi phục và khoá không bao giờ được điền lại vào ô hay
// ghi log.

const (
	codeTitle = "Nhập mã hai lớp"
	totpTitle = "Bật mã hai lớp"

	// skewMessage chỉ hiện khi mã khớp một bước ĐÃ QUA (auth.ErrClockSkew), không bao giờ cho mã tương lai.
	skewMessage = "Mã này của một lúc đã qua: giờ của điện thoại và máy chủ lệch nhau. Bật đặt giờ tự động trên điện thoại, " +
		"xem giờ máy chủ, rồi gõ mã mới."
	// quietZone là lề trắng quanh mã QR, tính bằng ô; chuẩn QR đòi bốn ô.
	quietZone = 4
)

// codeData là dữ liệu của trang hỏi mã.
type codeData struct {
	Message string // vì sao lần vừa rồi không được; rỗng khi mới mở
	Clock   string // giờ máy chủ, in kèm mọi lần sai để người dùng tự so với điện thoại
}

// totpData là dữ liệu của trang đăng ký mã.
type totpData struct {
	Message, Clock string
	Required       bool    // vai trò bắt buộc mã, nên chưa làm được việc khác
	NoPassword     bool    // vào qua nhà cung cấp: form không hỏi mật khẩu
	Key            string  // khoá chia nhóm bốn ký tự cho người gõ tay
	Sealed         string  // ô niêm, gửi lại cùng mã
	QR             qrImage // địa chỉ otpauth vẽ thành ô vuông
}

// qrImage là mã QR dạng SVG: cạnh Side ô, gồm cả lề, và một đường vẽ mọi ô đen.
type qrImage struct {
	Side int
	Path string
}

// drawQR vẽ text thành qrImage, mức sửa lỗi M. Vẽ bằng SVG trong trang chứ không phải ảnh PNG: không cần đường phục
// vụ ảnh mang khoá trong địa chỉ, và CSP không phải nới img-src. Đường vẽ chỉ gồm chữ số và lệnh SVG, đi qua
// html/template như mọi thuộc tính. Lỗi khi text quá dài cho một mã QR.
func drawQR(text string) (qrImage, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return qrImage{}, fmt.Errorf("draw the QR code: %w", err)
	}
	var path strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				path.WriteString("M" + strconv.Itoa(x+quietZone) + " " + strconv.Itoa(y+quietZone) + "h1v1h-1z")
			}
		}
	}
	return qrImage{Side: code.Size + 2*quietZone, Path: path.String()}, nil
}

// inGroups chia key thành nhóm bốn ký tự cách nhau bằng dấu cách; ứng dụng sinh mã bỏ qua dấu cách khi người ta gõ tay.
func inGroups(key string) string {
	var out strings.Builder
	for i, r := range key {
		if i > 0 && i%4 == 0 {
			out.WriteByte(' ')
		}
		out.WriteRune(r)
	}
	return out.String()
}

// serverClock là giờ máy chủ lúc này theo múi zone của bản cài, có cả giây: người dùng so nó với giờ điện thoại.
func serverClock(zone string) string {
	return time.Now().In(localtime.Zone(zone)).Format("02/01 15:04:05 -07:00")
}

// stepToken trả token của bước chờ mã trong cookie của r, hay rỗng.
func (s *Site) stepToken(r *http.Request) logging.Secret {
	c, err := r.Cookie(s.step)
	if err != nil {
		return ""
	}
	return logging.Secret(c.Value)
}

// backToPassword bỏ cookie bước chờ và đưa về ô mật khẩu: bước chờ không còn thì gõ mã bao nhiêu cũng vô ích.
func (s *Site) backToPassword(w http.ResponseWriter, r *http.Request) {
	s.setStep(w, "", -1)
	http.Redirect(w, r, "/login?again=1", http.StatusSeeOther)
}

// codeForm là GET /login/code. Không chạm PostgreSQL: bước chờ được kiểm khi gửi mã.
func (s *Site) codeForm(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	if s.stepToken(r) == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, s.pages.code, view{Title: codeTitle, Data: codeData{}})
}

// loginCode là POST /login/code: mã đúng thì bỏ cookie bước chờ, ghi cookie phiên và chuyển tới đường đã định. Đường đó
// qua safeNext lần nữa dù đã qua lúc đăng nhập: nó đi một vòng qua database. Kết quả đếm vào siem_login_total.
func (s *Site) loginCode(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không đăng nhập được") {
		return
	}
	step := s.stepToken(r)
	if step == "" {
		s.backToPassword(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	out, err := s.auth.CompleteLogin(ctx, step, logging.Secret(r.PostForm.Get("code")), origin(w, r))
	refused := func(status int, result, message string) {
		s.logins.WithLabelValues(result).Inc()
		data := codeData{Message: message, Clock: serverClock(out.TimeZone)}
		s.render(w, r, status, s.pages.code, view{Title: codeTitle, Data: data})
	}
	throttled, isThrottled := errors.AsType[*auth.ThrottledError](err)
	switch {
	case err == nil:
		s.logins.WithLabelValues("ok").Inc()
		s.setStep(w, "", -1)
		s.setCookie(w, out.Session.Token.Reveal(), int(auth.SessionLife.Seconds()))
		http.Redirect(w, r, safeNext(out.Next), http.StatusSeeOther) //nolint:gosec // G710: qua safeNext (TestWeb_CodeStep)
	case errors.Is(err, auth.ErrNoStep):
		s.backToPassword(w, r)
	case errors.Is(err, auth.ErrClockSkew): // trước ErrDenied: nó bọc ErrDenied
		refused(http.StatusUnauthorized, "code", skewMessage)
	case errors.Is(err, auth.ErrDenied):
		refused(http.StatusUnauthorized, "code",
			"Mã không đúng, đã dùng rồi, hoặc tài khoản đang phải chờ. Đợi một phút rồi gõ mã mới.")
	case isThrottled:
		refused(http.StatusTooManyRequests, "throttled", throttledText(w, throttled.Wait))
	default:
		result := "error"
		if errors.Is(err, auth.ErrBusy) {
			result = "busy"
		}
		s.logins.WithLabelValues(result).Inc()
		s.failed(w, r, err)
	}
}

// totpPage là GET /me/totp: sinh một khoá mới và hiện nó. Không ghi gì vào database, nên mở trang rồi bỏ đi không để
// lại gì; tải lại trang thì khoá khác.
func (s *Site) totpPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	enrolment, err := s.auth.BeginEnrolment(who)
	switch {
	case errors.Is(err, auth.ErrEnrolled), errors.Is(err, auth.ErrCannotGrant):
		// Đã có mã, hay còn mật khẩu đầu tiên: trang của tôi nói việc cần làm.
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	case errors.Is(err, auth.ErrStaleSession):
		s.staleSession(w, r, who)
	case err != nil:
		s.failed(w, r, err)
	default:
		s.totpForm(w, r, who, http.StatusOK, enrolment, "")
	}
}

// totpForm trả trang đăng ký của enrolment với mã status và câu message; có message thì in kèm giờ máy chủ.
func (s *Site) totpForm(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, enrolment auth.Enrolment,
	message string,
) {
	image, err := drawQR(enrolment.URL.Reveal())
	if err != nil {
		s.failed(w, r, err)
		return
	}
	data := totpData{
		Message: message, Required: who.MustEnroll, Key: inGroups(enrolment.Key), Sealed: enrolment.Sealed, QR: image,
		NoPassword: who.NoPassword,
	}
	if message != "" {
		data.Clock = serverClock(who.TimeZone)
	}
	s.render(w, r, status, s.pages.totp, view{Title: totpTitle, Who: who, Data: data})
}

// enrolTOTP là POST /me/totp. Xong thì nhận cookie của phiên mới và hiện mười mã khôi phục, chỉ trong phản hồi này nên
// không chuyển hướng. Bị từ chối thì hiện lại ĐÚNG khoá đó: người dùng đã quét nó, sinh khoá mới là bắt họ quét lại.
func (s *Site) enrolTOTP(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không bật được mã hai lớp") {
		return
	}
	sealed := r.PostForm.Get("sealed")
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	session, codes, err := s.auth.Enrol(ctx, who, sealed, logging.Secret(r.PostForm.Get("current")),
		logging.Secret(r.PostForm.Get("code")), origin(w, r))
	if len(codes) > 0 {
		s.recoveryPage(w, r, who, session, codes, err)
		return
	}

	throttled, isThrottled := errors.AsType[*auth.ThrottledError](err)
	var (
		status  = http.StatusUnprocessableEntity
		message string
		again   = s.auth.ResumeEnrolment
	)
	switch {
	case errors.Is(err, auth.ErrEnrolled), errors.Is(err, auth.ErrCannotGrant):
		http.Redirect(w, r, "/me", http.StatusSeeOther)
		return
	case errors.Is(err, auth.ErrStaleSession):
		s.staleSession(w, r, who)
		return
	case errors.Is(err, auth.ErrEnrolExpired):
		message = "Trang đã quá 10 phút. Xoá mục vừa thêm trong ứng dụng, rồi quét lại mã mới bên dưới."
		again = func(by auth.Principal, _ string) (auth.Enrolment, error) { return s.auth.BeginEnrolment(by) }
	case errors.Is(err, auth.ErrClockSkew):
		message = skewMessage
	case errors.Is(err, auth.ErrDenied):
		message = secretWrong(who) + " không đúng, hoặc tài khoản đang phải chờ. Đợi một phút rồi thử lại."
	case isThrottled:
		status, message = http.StatusTooManyRequests, throttledText(w, throttled.Wait)
	default:
		s.failed(w, r, err)
		return
	}
	enrolment, err := again(who, sealed)
	if err != nil {
		// Ô niêm hết hạn giữa chừng: khoá mới, câu báo giữ nguyên.
		if enrolment, err = s.auth.BeginEnrolment(who); err != nil {
			s.failed(w, r, err)
			return
		}
	}
	s.totpForm(w, r, who, status, enrolment, message)
}

// secretWrong là phần đầu của câu báo gõ sai, đúng với những ô mà người who được hỏi.
func secretWrong(who auth.Principal) string {
	if who.NoPassword {
		return "Mã"
	}
	return "Mật khẩu hoặc mã"
}

// staleSession trả trang nói người không có mật khẩu phải đăng nhập lại trước khi bật mã hai lớp.
func (s *Site) staleSession(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusForbidden, s.pages.message, view{
		Title: "Đăng nhập lại để bật mã hai lớp", Who: who,
		Data: "Bạn không có mật khẩu ở đây, nên chỉ bật được mã hai lớp trong 10 phút sau khi đăng nhập. Đăng xuất rồi đăng nhập lại.",
	})
}

// recoveryPage hiện mã khôi phục đúng một lần. err khác nil là không biết đã ghi chưa (auth.Enrol): vẫn hiện mã, vì
// nếu đã ghi mà không hiện thì không ai lấy lại được, và không đổi cookie vì không có phiên nào chắc chắn.
func (s *Site) recoveryPage(w http.ResponseWriter, r *http.Request, who auth.Principal, session auth.Session,
	codes []logging.Secret, err error,
) {
	lines := make([]string, len(codes))
	for i, c := range codes {
		lines[i] = c.Reveal()
	}
	data := secretData{
		Intro: "Đây là mười mã khôi phục. Mỗi mã dùng một lần, thay cho mã sáu số khi mất điện thoại. Cất chúng ở chỗ khác điện thoại.",
		Kind:  "mã khôi phục", Secret: strings.Join(lines, "\n"), Back: "/me", BackText: "Về trang của tôi",
	}
	status := http.StatusOK
	if err != nil {
		s.log.WarnContext(r.Context(), "enrol second factor: outcome unknown", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
		status = http.StatusServiceUnavailable
		data.Warning = "Không chắc mã hai lớp đã được bật. Chép các mã này, rồi đăng nhập lại: được hỏi mã sáu số là đã bật, " +
			"không thì bật lại từ đầu."
	} else {
		s.setCookie(w, session.Token.Reveal(), int(auth.SessionLife.Seconds()))
	}
	who.MustEnroll = false // trang này đã qua bước đăng ký: thanh đầu không được giữ người dùng ở lại
	s.secretPage(w, r, who, status, "Mã khôi phục", data)
}

// removeTOTP là POST /me/totp/remove: gỡ mã sau khi gõ lại mật khẩu và một mã. Đổi điện thoại là gỡ rồi bật lại.
func (s *Site) removeTOTP(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không gỡ được mã hai lớp") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	session, err := s.auth.RemoveTOTP(ctx, who, logging.Secret(r.PostForm.Get("current")),
		logging.Secret(r.PostForm.Get("code")), origin(w, r))
	refused := func(status int, message string) {
		s.mePage(w, r, who, status, "Chưa gỡ: "+message+" Giờ máy chủ lúc này: "+serverClock(who.TimeZone)+".")
	}
	throttled, isThrottled := errors.AsType[*auth.ThrottledError](err)
	switch {
	case err == nil:
		s.setCookie(w, session.Token.Reveal(), int(auth.SessionLife.Seconds()))
		http.Redirect(w, r, "/me?mfa=removed", http.StatusSeeOther)
	case errors.Is(err, auth.ErrNotEnrolled), errors.Is(err, auth.ErrCannotGrant):
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	case errors.Is(err, auth.ErrEmergency):
		refused(http.StatusConflict, "tài khoản khẩn cấp không gỡ được mã hai lớp. Muốn đổi khoá thì tạo tài khoản khẩn cấp khác bằng siemctl rồi khoá cái này.")
	case errors.Is(err, auth.ErrClockSkew):
		refused(http.StatusUnprocessableEntity, skewMessage)
	case errors.Is(err, auth.ErrDenied):
		refused(http.StatusUnprocessableEntity,
			strings.ToLower(secretWrong(who))+" không đúng, hoặc tài khoản đang phải chờ. Đợi một phút rồi thử lại.")
	case isThrottled:
		refused(http.StatusTooManyRequests, throttledText(w, throttled.Wait))
	default:
		s.failed(w, r, err)
	}
}
