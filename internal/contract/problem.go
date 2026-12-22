// Package contract giữ mã ổn định của API công khai (quy-tac-code mục 3): client so sánh các giá
// trị này, nên đổi hay xoá một mã là đổi hợp đồng và cần ADR. Thêm mã mới thì không.
package contract

// Giá trị "type" của thân lỗi RFC 9457 (06-3 mục 3.1). Client quyết định theo type chứ không theo
// title hay detail: hai trường đó là chữ cho người đọc và được đổi tự do.
const (
	ProblemInvalidParameter = "urn:siem:problem:invalid-parameter"
	ProblemInvalidCursor    = "urn:siem:problem:invalid-cursor"
	ProblemUnauthenticated  = "urn:siem:problem:unauthenticated"
	ProblemTenantForbidden  = "urn:siem:problem:tenant-forbidden"
	ProblemNotFound         = "urn:siem:problem:not-found"
	ProblemMethodNotAllowed = "urn:siem:problem:method-not-allowed"
	ProblemInternal         = "urn:siem:problem:internal"
	ProblemUnavailable      = "urn:siem:problem:unavailable"
)
