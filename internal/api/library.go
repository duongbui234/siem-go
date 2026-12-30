package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Kho luật đi kèm qua REST (ADR-0058): xem danh sách, xem một luật, thêm MỘT luật vào bộ luật ở chế độ nháp. Việc và lời
// từ chối nằm ở RuleDesk (librarydesk.go), chung với trang /library.

// libraryRoutes là các đường của kho. Đọc cần quyền đọc luật, thêm cần đúng quyền tạo một luật nháp.
func (h *Handler) libraryRoutes() []Route {
	return []Route{
		{Pattern: "GET /v1/library", Perm: auth.RulesRead, Handler: h.adapt(h.listLibrary)},
		{Pattern: "GET /v1/library/{id}", Perm: auth.RulesRead, Handler: h.adapt(h.getLibraryRule)},
		{Pattern: "POST /v1/library/{id}", Perm: auth.RulesDraft, Action: ActionRuleCreate, Handler: h.named(h.postLibraryRule)},
	}
}

// parseLibraryQuery đọc log_source, technique, level, limit, cursor. Tham số lạ, lặp hay viết hỏng, và mức không có, bị
// từ chối như ở danh sách cảnh báo: bị lờ đi hay trả rỗng thì người gọi tưởng kho không có luật nào như vậy.
func parseLibraryQuery(r *http.Request) (LibraryFilter, *apiError) {
	var f LibraryFilter
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return f, badParameter("The query string is malformed")
	}
	for name, values := range q {
		switch name {
		case "log_source", "technique", "level", "limit", "cursor":
		default:
			return f, badParameter("Only log_source, technique, level, limit and cursor are accepted")
		}
		if len(values) != 1 {
			return f, badParameter("Give each parameter once")
		}
	}
	f.LogSource, f.Level, f.Cursor = q.Get("log_source"), q.Get("level"), q.Get("cursor")
	// Mã ATT&CK viết thường cũng nhận, như trang /library.
	f.Technique = strings.ToUpper(q.Get("technique"))
	switch f.Level {
	case "", "info", "low", "medium", "high", "critical":
	default:
		return f, badParameter("level must be info, low, medium, high or critical")
	}
	if q.Has("limit") {
		if f.Limit, err = strconv.Atoi(q.Get("limit")); err != nil || f.Limit < 1 || f.Limit > maxLibraryPage {
			return f, badParameter("limit must be an integer from 1 to " + strconv.Itoa(maxLibraryPage))
		}
	}
	return f, nil
}

// listLibrary là GET /v1/library. Không đòi kho PostgreSQL đã sẵn: kho luật nằm trong binary.
func (h *Handler) listLibrary(r *http.Request, _ Caller) ([]byte, *apiError) {
	f, apiErr := parseLibraryQuery(r)
	if apiErr != nil {
		return nil, apiErr
	}
	page, err := h.desk.LibraryList(r.Context(), f)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	return encode(page)
}

// libraryID đọc mã luật ở đường dẫn. Mã sai dạng là 404 như mã không có.
func libraryID(r *http.Request) (string, *apiError) {
	id := r.PathValue("id")
	if !detect.ValidID(id) {
		return "", noLibraryRule()
	}
	return id, nil
}

// getLibraryRule là GET /v1/library/{id}.
func (h *Handler) getLibraryRule(r *http.Request, _ Caller) ([]byte, *apiError) {
	id, apiErr := libraryID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	rule, err := h.desk.LibraryGet(r.Context(), id)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	return encode(rule)
}

// postLibraryRule là POST /v1/library/{id}: thêm đúng một luật, ở chế độ nháp, không có thân. Trả 201 như POST
// /v1/rules; luật đã có hay đã gỡ là 409, đủ trần số luật là 409 nói trần nào.
func (h *Handler) postLibraryRule(w http.ResponseWriter, r *http.Request, by Caller) {
	body, apiErr := h.addLibraryRule(r, by)
	h.respond(w, r, http.StatusCreated, body, apiErr)
}

// addLibraryRule là thân của postLibraryRule.
func (h *Handler) addLibraryRule(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	id, apiErr := libraryID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	change, err := h.desk.LibraryAdd(r.Context(), by, id)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(change)
}
