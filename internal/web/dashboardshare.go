package web

// Chia sẻ, xuất và nhập trang người dùng (LLD 14 mục 3.10, ADR-0063). Không có liên kết công khai: cả bốn đường đòi đăng
// nhập và quyền tìm sự kiện. Ai làm được gì với trang nào là việc của api.DashboardEditor (dashboard.Service), không xét
// lại ở đây; CSRF được api chặn trước khi tới handler.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
)

const (
	// maxImportPage là trần một tệp trang được nhập, bằng trần của một trang đã lưu (LLD 14 mục 5).
	maxImportPage = 64 << 10
	// maxImportForm là trần cả thân form nhập: tệp cộng phần đầu multipart.
	maxImportForm = maxImportPage + 4<<10
	// pageImportFailed và pageShareFailed là tiêu đề của trang báo lỗi.
	pageImportFailed = "Chưa nhập được trang"
	pageShareFailed  = "Chưa đổi được việc chia sẻ"
)

// dashboardShare là POST /dashboards/{id}/share với shared=true hay false. Bỏ chia sẻ trang của người khác (người quản
// người dùng) thì họ không còn mở được nó, nên đưa họ về danh sách thay vì một trang 404.
func (s *Site) dashboardShare(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, pageShareFailed) {
		return
	}
	// Chỉ hai chữ được nhận: một giá trị lạ mà bị hiểu là "false" hay "true" là đổi người xem được trang ngoài ý người bấm.
	shared := r.PostForm.Get("shared")
	if shared != "true" && shared != "false" {
		s.message(w, r, http.StatusBadRequest, pageShareFailed, "Không đọc được form.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id := r.PathValue("id")
	visible, err := s.dashboards.SetShared(ctx, who, id, shared == "true", dashboardOrigin(w, r))
	switch {
	case errors.Is(err, api.ErrDashboardOwnerless):
		s.render(w, r, http.StatusConflict, s.pages.message, view{
			Title: pageShareFailed, Who: who, Data: "Trang không chủ luôn được chia sẻ. Muốn bỏ nó thì xoá.",
		})
	case err != nil:
		s.dashboardRefused(w, r, who, err)
	case visible:
		http.Redirect(w, r, "/dashboards/"+url.PathEscape(id), http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/dashboards", http.StatusSeeOther)
	}
}

// dashboardExport là GET /dashboards/{id}/export: tệp YAML của trang để tải về. Tên tệp là khoá "id" trong tệp, đã qua
// phép kiểm dạng ở dịch vụ (chỉ a-z, 0-9 và "-"), nên không chen được gì vào header. Content-Disposition "attachment" để
// trình duyệt tải về chứ không dựng thành trang.
func (s *Site) dashboardExport(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	file, err := s.dashboards.Source(ctx, who, r.PathValue("id"))
	if err != nil {
		s.dashboardRefused(w, r, who, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file.ID+`.yaml"`)
	_, _ = w.Write(file.Data) //nolint:gosec // G705: tải về chứ không dựng thành HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
}

// dashboardImportForm là GET /dashboards/import.
func (s *Site) dashboardImportForm(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusOK, s.pages.pageImport, view{Title: "Nhập tệp trang", Who: who})
}

// dashboardImport là POST /dashboards/import: đọc một tệp rồi tạo một trang mới, riêng, của người nhập. Thân được đọc
// theo luồng (MultipartReader) chứ không ParseMultipartForm, nên không có tệp tạm nào trên đĩa và không quá maxImportForm
// byte nào được đọc.
func (s *Site) dashboardImport(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	data, status, problem := readImportedPage(w, r)
	if problem != "" {
		s.render(w, r, status, s.pages.message, view{Title: pageImportFailed, Who: who, Data: problem})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id, err := s.dashboards.Import(ctx, who, data, dashboardOrigin(w, r))
	var invalid *api.DashboardInvalidError
	switch {
	case errors.As(err, &invalid):
		// Lý do nói ô nào, biến nào; chữ của tệp trong đó đi qua bộ thoát và bộ lọc của render.
		s.render(w, r, http.StatusUnprocessableEntity, s.pages.message, view{
			Title: pageImportFailed, Who: who, Data: "Tệp chưa hợp lệ: " + invalid.Error(),
		})
	case err != nil:
		s.dashboardRefused(w, r, who, err)
	default:
		http.Redirect(w, r, "/dashboards/"+url.PathEscape(id), http.StatusSeeOther)
	}
}

// readImportedPage trả byte của phần "file" trong form. problem khác rỗng là câu từ chối, kèm mã trả lời: 413 khi tệp
// hay cả thân quá trần, 400 khi không phải form có tệp.
func readImportedPage(w http.ResponseWriter, r *http.Request) (data []byte, status int, problem string) {
	const unreadable, tooLarge = "Không đọc được form.", "Tệp lớn hơn 64 KiB."
	r.Body = http.MaxBytesReader(w, r.Body, maxImportForm)
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, http.StatusBadRequest, unreadable
	}
	for {
		part, err := parts.NextPart()
		if errors.Is(err, io.EOF) {
			return nil, http.StatusBadRequest, "Chưa chọn tệp."
		}
		if err == nil && part.FormName() != "file" {
			continue
		}
		if err == nil {
			data, err = io.ReadAll(io.LimitReader(part, maxImportPage+1))
		}
		if _, large := errors.AsType[*http.MaxBytesError](err); large || len(data) > maxImportPage {
			return nil, http.StatusRequestEntityTooLarge, tooLarge
		}
		switch {
		case err != nil:
			return nil, http.StatusBadRequest, unreadable
		case len(data) == 0:
			return nil, http.StatusBadRequest, "Chưa chọn tệp, hay tệp rỗng."
		}
		return data, http.StatusOK, ""
	}
}
