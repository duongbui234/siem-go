# 03: Protobuf và `buf`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform

**What to build:** Hợp đồng trên bus Kafka (`ingest`, `event`, `alert`, `signal`, `dlq`) có mã Go sinh sẵn và được CI bảo vệ, để mọi target trao đổi bằng cùng một kiểu và không ai đổi số trường mà không biết (F-08 phần protobuf).

**Blocked by:** None (can start immediately)

- [ ] Tệp `.proto` theo 06-1 mục 4 và 06-10 mục 3.1 (gồm `CHANNEL_OTLP_HTTP = 8`, `ORIGIN_RISK_RULE = 6`, `Alert` trường 20–23), `go_package` dưới `gen/siem/...`
- [ ] `buf lint` STANDARD xanh; `buf breaking` so với `main` trong CI
- [ ] Mã sinh vào `gen/` và được commit; CI sinh lại và đỏ khi có diff
- [ ] Điểm hỏng: đổi số một trường trên nhánh thử thì `buf breaking` đỏ; ghi vào Comments
- [ ] `make check` gọi các kiểm này để máy và CI giống nhau
