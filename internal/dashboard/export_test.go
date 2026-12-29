package dashboard

// Entries trả số mục đang cất, cho bài thử trần bộ nhớ đệm.
func Entries(s *Service) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cache)
}
