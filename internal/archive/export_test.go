package archive

import "crypto/sha256"

// DigestOf băm một đoạn byte.
func DigestOf(b []byte) Digest { return sha256.Sum256(b) }

// SetMaxRows thay số offset của một tệp, để bài thử có nhiều tệp với vài chục dòng.
func (a *Archiver) SetMaxRows(n int64) { a.maxRows = n }

// ManifestKey cho bài thử tìm bản kê của một tệp.
func ManifestKey(key string) string { return manifestKey(key) }
