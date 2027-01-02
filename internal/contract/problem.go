// Package contract giữ những gì nhiều gói phải hiểu giống nhau: mã ổn định của API công khai (quy-tac-code mục 3)
// và Scope, tập nguồn một người được xem, mà kho cảnh báo, api và web cùng dùng. Client so sánh các mã, nên đổi
// hay xoá một mã là đổi hợp đồng và cần ADR; thêm mã mới thì không. Một tình huống có đúng một mã ở mọi API.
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
	ProblemForbidden        = "urn:siem:problem:forbidden"         // 403: đã đăng nhập nhưng vai trò không có quyền
	ProblemTooManyRequests  = "urn:siem:problem:too-many-requests" // 429: thử lại sau Retry-After
	ProblemWrongHost        = "urn:siem:problem:wrong-host"        // 421: header Host không phải tên loopback
	ProblemInvalidQuery     = "urn:siem:problem:invalid-query"     // 400: câu tìm sai, kèm position và hint
	ProblemSearchNotDone    = "urn:siem:problem:search-not-done"   // 409: câu tìm chưa có kết quả, kèm state
	ProblemExpired          = "urn:siem:problem:expired"           // 410: kết quả đã quá hạn giữ
	ProblemResultLost       = "urn:siem:problem:result-lost"       // 410: kết quả đã mất, chạy lại
	ProblemInvalidRule      = "urn:siem:problem:invalid-rule"      // 400: tệp luật sai, kèm errors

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
	ProblemOverQuota           = "urn:siem:problem:over-quota" // 429: nguồn gửi quá hạn mức byte mỗi giây của nó (ADR-0068)
)
