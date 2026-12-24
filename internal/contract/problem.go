// Package contract giữ mã ổn định của API công khai (quy-tac-code mục 3): client so sánh các giá
// trị này, nên đổi hay xoá một mã là đổi hợp đồng và cần ADR. Thêm mã mới thì không. Một tình
// huống có đúng một mã ở mọi API.
package contract

// Giá trị "type" của thân lỗi RFC 9457 (LLD 01 mục 3, LLD 03 mục 3.8). Client quyết định theo type
// chứ không theo title hay detail: hai trường đó là chữ cho người đọc và được đổi tự do.
const (
	ProblemInvalidParameter = "urn:siem:problem:invalid-parameter"
	ProblemInvalidCursor    = "urn:siem:problem:invalid-cursor"
	ProblemUnauthenticated  = "urn:siem:problem:unauthenticated"
	ProblemNotFound         = "urn:siem:problem:not-found"
	ProblemMethodNotAllowed = "urn:siem:problem:method-not-allowed"
	ProblemInternal         = "urn:siem:problem:internal"
	ProblemUnavailable      = "urn:siem:problem:unavailable"
	ProblemConflict         = "urn:siem:problem:conflict"

	// Của POST /ingest (LLD 03 mục 3.8).
	ProblemEmptyBody           = "urn:siem:problem:empty-body"
	ProblemBadIdempotencyKey   = "urn:siem:problem:bad-idempotency-key"
	ProblemUnreadableBody      = "urn:siem:problem:unreadable-body"
	ProblemBadJSONArray        = "urn:siem:problem:bad-json-array"
	ProblemRequestTimeout      = "urn:siem:problem:request-timeout"
	ProblemBodyTooLarge        = "urn:siem:problem:body-too-large"
	ProblemTooManyRecords      = "urn:siem:problem:too-many-records"
	ProblemUnsupportedEncoding = "urn:siem:problem:unsupported-encoding"
	ProblemSourceBusy          = "urn:siem:problem:source-busy"
)
