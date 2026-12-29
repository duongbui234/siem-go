//go:build integration

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestE2E_RealtimeAlert_NFR04: một dòng khớp luật tức thời thành cảnh báo đọc được ở GET /v1/alerts trong 30 giây, đo
// trên 100 dòng của 100 người dùng khác nhau để mỗi dòng có cảnh báo riêng; 99 dòng phải đạt. Đây là đường đầy đủ của
// bản cài một tiến trình: syslog, normalizer, events.norm, matcher, alert, jobs, PostgreSQL, api.
//
// Đo từ lúc gửi dòng tới lúc người trực thấy cảnh báo, nên gồm cả nhịp thăm 250 ms của bài. Gửi rải 10 dòng mỗi nửa
// giây, không dồn một lần: một lô 100 dòng sẽ chỉ đo đúng một lần đi qua đường.
func TestE2E_RealtimeAlert_NFR04(t *testing.T) {
	t.Parallel()
	const total, perBurst, budget = 100, 10, 30 * time.Second
	rules := t.TempDir()
	rule := "id: sai-mat-khau\nversion: 1\nname: Một lần sai mật khẩu\nseverity: high\nmode: alert\nkind: realtime\n" +
		"entity: [user.name]\nquery: \"class_uid=3002 status_id=2\"\n"
	if err := os.WriteFile(filepath.Join(rules, "sai-mat-khau.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, rules)
	run := in.start(t)

	sent := map[string]time.Time{}
	seen := map[string]time.Duration{}
	// look đọc danh sách cảnh báo một lần và ghi độ trễ của người dùng mới thấy.
	look := func() {
		t.Helper()
		for _, user := range run.alertedUsers(t) {
			if at, ok := sent[user]; ok {
				if _, done := seen[user]; !done {
					seen[user] = time.Since(at)
				}
			}
		}
	}
	for first := 0; first < total; first += perBurst {
		var lines bytes.Buffer
		for i := first; i < first+perBurst; i++ {
			user := fmt.Sprintf("u%03d", i)
			fmt.Fprintf(&lines, "<86>1 %s web01 sshd 2211 - - Failed password for %s from 45.9.1.2 port %d ssh2\n",
				time.Now().UTC().Format(time.RFC3339Nano), user, 40000+i)
			sent[user] = time.Now()
		}
		run.sendRaw(t, lines.Bytes())
		look()
		time.Sleep(500 * time.Millisecond)
	}
	// Đợi hết hạn của dòng gửi sau cùng rồi mới kết luận, trừ khi đã thấy đủ.
	for deadline := time.Now().Add(budget); len(seen) < total && time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		look()
	}

	var late []string
	var delays []time.Duration
	for user := range sent {
		d, ok := seen[user]
		if !ok || d > budget {
			late = append(late, user)
			continue
		}
		delays = append(delays, d)
	}
	slices.Sort(delays)
	if len(delays) == 0 {
		t.Fatalf("không dòng nào ra cảnh báo trong %s", budget)
	}
	t.Logf("%d/%d dòng ra cảnh báo trong %s; trung vị %s, chậm nhất trong số đạt %s", len(delays), total, budget,
		delays[len(delays)/2].Round(time.Millisecond), delays[len(delays)-1].Round(time.Millisecond))
	if len(delays) < total-1 {
		slices.Sort(late)
		t.Errorf("chỉ %d/%d đạt NFR-04; trễ hay mất: %v", len(delays), total, late)
	}
}

// alertedUsers gọi GET /v1/alerts bằng khoá API của người trực và trả giá trị user.name của thực thể trên mọi cảnh báo
// trong trang đầu (500 cảnh báo, đủ cho bài).
func (r *running) alertedUsers(t *testing.T) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.api+"/v1/alerts?limit=500", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.in.apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/alerts = %d", resp.StatusCode)
	}
	var body struct {
		Alerts []apiAlert `json:"alerts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("đọc thân /v1/alerts: %v", err)
	}
	var users []string
	for _, a := range body.Alerts {
		for _, f := range a.Entity {
			if f.Field == "user.name" {
				users = append(users, f.Value)
			}
		}
	}
	return users
}
