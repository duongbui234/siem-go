package api

// SetMaxConns hạ trần số kết nối của cổng, cho bài không muốn mở đủ 1.024 kết nối. Gọi trước Run: trường này không có
// khoá.
func SetMaxConns(s *Service, n int) { s.maxConns = n }
