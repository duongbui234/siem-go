# 24: Kafka nghẽn 60 giây không mất log; đóng giai đoạn 0

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, docs
**Thiết kế:** mục 6, 9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/24-synctest.md`, Đồng hồ giả, `synctest.Wait`

**What to build:** Kafka nghẽn 60 giây trong lúc log vẫn tới: `/readyz` và `/healthz` 200 suốt, sau đó không thiếu sự kiện nào. Cả bảy bài thoát của giai đoạn đều đạt.

**Blocked by:** 03, 15, 17, 22, 23

**Kiểm nhanh:** `go test -race -tags integration ./internal/e2e/... ./internal/platform/...`, rồi đủ bảy bài thoát

- [ ] `TestE2E_KafkaStalled_INV01`: nghẽn thật 60 giây, số mã sự kiện khác nhau bằng số đã gửi. Chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [ ] `TestReadyz_KafkaStalled60s`: cùng ca đó với đồng hồ giả
- [ ] Bảy tiêu chí thoát của spec: mỗi cái có lệnh và kết quả trong Comments, gồm lượt CI chạy 20 lần
- [ ] Kiến trúc, sổ nợ và kế hoạch khớp mã; README chỉ nói điều đã thử

## Comments

Làm ngày 24/12/2026.

**Đỏ trước.** `TestE2E_KafkaStalled_INV01` chép sang một worktree ở commit `cf89297` (trước ticket 23): đỏ sau 37 s, `/readyz = 503 not ready: ingest-gateway sau 31.040870687s nghẽn, muốn 200 suốt`. `TestReadyz_KafkaStalled60s` đỏ khi phá `watchKafka` cho hạ `/readyz` như mã cũ.

**Bảy tiêu chí thoát**, chạy trên mã sau ticket 23, lab một máy:

1. Mọi test Kafka cũ xanh, trừ các test mốc: `make test-integration` mã 0, 33 gói `ok`.
2. CI 20 lần song song: ghi sau khi push commit này.
3. Giết `normalizer` giữa ghi và commit: `go test -race -tags integration -v ./internal/e2e/ -run KilledBetweenProduceAndCommit` đạt: chết sau khi ghi 200/200 bản ghi, chưa commit; kho 400 dòng, 200 `event_id` khác nhau.
4. Tạo lại topic: không một bài nào đi hết cả chuỗi "thoát, chạy lại, đủ dữ liệu"; nó ghép từ các bài từng target, như spec chia. Thoát: `TestGuard_RecreatedAfterSilence` (`topic guard: topic …-events.norm: kafka topic was deleted or recreated`, mã 1), `TestIngest_TopicRecreated`, `TestNormalizer_OutputTopicRecreated` (kèm: offset không commit). Chạy lại và đủ dữ liệu: `TestSink_TopicRecreated_INV11` (200 dòng của hai đời topic), `TestSink_TopicRecreatedWhileStopped_INV11`. Cả năm đạt.
5. Nghẽn 60 giây: `go test -race -tags integration -v ./internal/e2e/ -run KafkaStalled` đạt sau 72 s: `đã gửi 170, kho có 170 sự kiện khác nhau trong 170 dòng`, `/readyz` và `/healthz` 200 ở mọi lần hỏi.
6. Một bản sao ở kiểu `cluster`: `TestApp_KafkaDownAtStart_F14` đạt, gồm ca một bản sao (mã 1, lỗi nêu `ingest.raw` và `replication factor is 1, need at least 3`, không bản ghi nào được ghi). Chạy tay ở [ticket 21](21-kiem-topic-truoc.md), tiền tố `t21-`.
7. Công thức định danh: `go test ./internal/ids/ -run 'Golden|SameBatch|RetrySameBatch'` đạt.

**Tài liệu.** `docs/kien-truc.md` và `docs/no-ky-thuat.md` đã khớp mã (TD-02, 17–23, 25 đã trả), không phải sửa; `kien-truc-check` xanh. LLD 02 mục 3.13 và bài 04 ghi tên mới của bài nghẽn.
