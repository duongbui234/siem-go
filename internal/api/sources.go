package api

import (
	"net/http"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
)

// Đường REST của nguồn (LLD 09 mục 3.9). Việc thật nằm ở SourceDesk, chung với trang. Cấp token không có đường REST: token
// chỉ hiện cho người, một lần, trên trang hay ở siemctl.

// defaultSilence là chữ "lấy ngưỡng mặc định": trường silent_after vắng khỏi thân.
const defaultSilence = -1

// sourceRoutes là các đường của nguồn.
func (h *Handler) sourceRoutes() []Route {
	return []Route{
		{Pattern: "GET /v1/sources", Perm: auth.SourcesRead, Handler: h.adapt(h.listSources)},
		{Pattern: "POST /v1/sources", Perm: auth.SourcesWrite, Action: ActionSourceCreate, Handler: h.named(h.postSource)},
		{
			Pattern: "DELETE /v1/sources/{id}/tokens/{token}", Perm: auth.SourcesWrite, Action: ActionTokenRevoke,
			Handler: h.named(h.deleteToken),
		},
	}
}

// listSources là GET /v1/sources: nguồn trong phạm vi của người gọi, theo tên.
func (h *Handler) listSources(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	sources, err := h.sourceDesk.List(r.Context(), by)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		Sources []SourceInfo `json:"sources"`
	}{Sources: sources})
}

// postSource là POST /v1/sources.
func (h *Handler) postSource(w http.ResponseWriter, r *http.Request, by Caller) {
	body, apiErr := h.createSource(r, by)
	h.respond(w, r, http.StatusCreated, body, apiErr)
}

// createSource là thân của postSource. silent_after vắng là ngưỡng mặc định, "" là không canh.
func (h *Handler) createSource(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	const want = `The body must be JSON {"id": …, "parser": …, "timezone": optional, "storage_class": optional, "silent_after": optional such as "30m", or "" to not watch, "mask_secrets": optional, true by default, "max_bytes_per_second": optional, 2000000 by default}`
	var body struct {
		ID           string  `json:"id"`
		Parser       string  `json:"parser"`
		Timezone     string  `json:"timezone"`
		StorageClass int     `json:"storage_class"`
		SilentAfter  *string `json:"silent_after"`
		MaskSecrets  *bool   `json:"mask_secrets"` // vắng là che
		// vắng là hạn mức có sẵn; khoảng cho phép do kho kiểm
		MaxBytesPerSecond *int64 `json:"max_bytes_per_second"`
	}
	if apiErr := decodeObject(r.Body, &body, want); apiErr != nil {
		return nil, apiErr
	}
	silent := time.Duration(defaultSilence)
	switch {
	case body.SilentAfter == nil:
	case *body.SilentAfter == "":
		silent = 0
	default:
		d, err := time.ParseDuration(*body.SilentAfter)
		if err != nil || d <= 0 {
			return nil, badParameter(want)
		}
		silent = d
	}
	if silent == defaultSilence {
		options, err := h.sourceDesk.Options(r.Context())
		if err != nil {
			return nil, h.deskError(r.Context(), err)
		}
		silent = options.DefaultSilentAfter
	}
	in := SourceSettings{
		ID: body.ID, Parser: body.Parser, Timezone: body.Timezone, StorageClass: body.StorageClass, SilentAfter: silent,
		NoMask: body.MaskSecrets != nil && !*body.MaskSecrets,
	}
	if limit := body.MaxBytesPerSecond; limit != nil {
		if *limit == 0 { // với kho, 0 nghĩa là "không khai"; người gọi viết ra số 0 thì chắc không định nói vậy
			return nil, badParameter(want)
		}
		in.MaxBytesPerSecond = *limit
	}
	if err := h.sourceDesk.Create(r.Context(), by, in); err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		ID string `json:"id"`
	}{body.ID})
}

// deleteToken là DELETE /v1/sources/{id}/tokens/{token}: thu hồi, không xoá dòng. 204 cả khi token đã thu hồi.
func (h *Handler) deleteToken(w http.ResponseWriter, r *http.Request, by Caller) {
	apiErr := h.checkReady()
	if apiErr == nil {
		if err := h.sourceDesk.RevokeToken(r.Context(), by, r.PathValue("id"), r.PathValue("token")); err != nil {
			apiErr = h.deskError(r.Context(), err)
		} else {
			h.storeUp(true)
		}
	}
	h.respond(w, r, http.StatusNoContent, nil, apiErr)
}
