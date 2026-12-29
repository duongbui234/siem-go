// Package content mang nội dung đi kèm bản phát hành (ADR-0032): parser, và sau này luật, trang và bảng tra. Nhúng vào
// binary nên chạy được khi không có mạng và đi cùng chữ ký của bản phát hành.
package content

import "embed"

// Parsers là các tệp parser đi kèm, dưới thư mục parsers/.
//
//go:embed parsers/*.yaml
var Parsers embed.FS
