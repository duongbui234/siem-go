package normalize

// SetSplitChunk hạ cỡ khúc ghi của sự kiện tách và đặt hàm chạy sau mỗi khúc đã bền, để test tích hợp giả được một tiến
// trình chết giữa hai khúc. Chỉ gọi trước Run.
func SetSplitChunk(s *Service, chunk int, after func() error) { s.chunk, s.afterChunk = chunk, after }
