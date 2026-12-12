# ADR-0001. ClickHouse là kho sự kiện duy nhất

- **Trạng thái:** Đề xuất. Hướng đã chốt (ddevtk, 11/12/2026); chờ duyệt văn bản này.
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** ghim bản tối thiểu là ClickHouse 26.8 LTS. Sửa theo: grill Phase 0 vòng 2 (12/12/2026) Q3 và câu trả lời của ddevtk cùng ngày (chọn 26.8 thay 26.3 vì cả hai là LTS và 26.8 được hỗ trợ lâu hơn).

## Bối cảnh và vấn đề

mini-siem lưu sự kiện của hàng trăm tenant, mục tiêu 50k EPS liên tục, đỉnh 100k EPS, giữ tra cứu được ít nhất 12 tháng (CMP-02, NFR-15). Kho phải chạy luật ngưỡng và tương quan bằng truy vấn, tra cứu 24 giờ p95 dưới 3 giây, và cài được tại chỗ ở khách Việt Nam với đội vận hành nhỏ. Bản định hướng ban đầu cân nhắc Elasticsearch; câu hỏi là chọn một kho hay hai kho (một cho tìm kiếm văn bản, một cho phân tích).

## Yếu tố quyết định

- Chi phí lưu trữ ở 50k EPS × 12 tháng: tỉ lệ nén quyết định số máy.
- Ngôn ngữ truy vấn đủ cho luật ngưỡng, gộp theo thực thể, cửa sổ thời gian.
- Đa tenant trên bảng chung với hàng trăm tenant.
- Giấy phép cho phép bán bản cài tại chỗ và SaaS.
- Một kho thì vận hành, sao lưu, cách ly tenant chỉ phải làm một lần.
- Tìm kiếm văn bản tự do trên `raw_data` (ĐH#12).

## Phương án đã cân nhắc

1. ClickHouse làm kho duy nhất.
2. OpenSearch (hoặc Elasticsearch) làm kho duy nhất.
3. ClickHouse cho phân tích, OpenSearch cho tìm kiếm văn bản.
4. Loki.

## Quyết định

Chọn **ClickHouse làm kho sự kiện duy nhất**, bản tối thiểu **26.8 LTS** (text index GA từ 26.2; 26.8 là bản LTS mới nhất lúc chốt). Chỉ chạy bản LTS; nâng giữa hai bản LTS là một commit riêng, chạy lại bộ đo của VM-1. VM-1 không còn chọn phiên bản, chỉ đo hiệu năng.

### Hệ quả

- Tốt: nén cột tốt, SQL đủ cho luật ngưỡng và luật rủi ro, TTL và tầng lưu trữ trên S3 có sẵn; bảng chung với `tenant_id` đầu `ORDER BY` chịu được hàng trăm tenant; giấy phép Apache 2.0.
- Tốt: một kho, một đường cách ly tenant (row policy cộng bộ dựng truy vấn `chquery`), một quy trình sao lưu.
- Xấu: text index làm thông lượng INSERT giảm khoảng 50% và tỉ lệ nén từ khoảng 9× xuống khoảng 6× trên benchmark công bố (NC-3 mục 1.4); phải đo ở 100k EPS (VM-11). Phương án lùi: chỉ index `observables`.
- Xấu: không có xếp hạng mức liên quan kiểu Lucene; tra cứu văn bản là khớp token, không phải tìm kiếm mờ.
- Xấu: cụm nhiều shard cần ClickHouse Keeper (3 nút) và cấu hình ghi cẩn thận (ghi thẳng bảng local với `insert_quorum`, HLD mục 8.3).

### Xác nhận

- F-02: chỉ `internal/storage/chquery` được import `github.com/ClickHouse/clickhouse-go` (`depguard`).
- `depguard` cấm `github.com/elastic/go-elasticsearch` và `github.com/opensearch-project/opensearch-go` trong toàn repo, thông điệp trỏ ADR này.
- F-06 đo thông lượng ghi và tra cứu ở 50k EPS có text index; số đo ghi vào VM-11.
- Compose lab ghim `clickhouse/clickhouse-server:26.8.x` theo digest; `scripts/lab-check.sh` đỏ khi phiên bản đang chạy khác tag đã ghim. DDL của 06-1, 06-10 và RFC-0001 phải chạy được trên bản tối thiểu (RFC-0001 đã chạy trên 26.8.62.8 ngày 12/12/2026).

## Ưu nhược của từng phương án

### ClickHouse làm kho duy nhất

- Ưu: nén tốt; SQL; TTL, S3; nhiều SIEM và nền tảng log lớn đã dùng (NC-3 mục 1.1).
- Nhược: tìm kiếm văn bản kém Lucene; Keeper và cấu hình ghi phân tán phức tạp.

### OpenSearch làm kho duy nhất

- Ưu: tìm kiếm văn bản mạnh; Wazuh dùng nền này (NC-2).
- Nhược: nén kém hơn nhiều, tốn máy ở 12 tháng; truy vấn gộp cho luật ngưỡng yếu hơn SQL; đa tenant bằng index riêng mỗi tenant gây quá nhiều shard ở hàng trăm tenant.

### ClickHouse cộng OpenSearch

- Ưu: mỗi kho làm việc nó giỏi.
- Nhược: hai kho phải đồng bộ, hai lần cách ly tenant, hai lần sao lưu; gấp đôi vận hành cho khách tại chỗ.

### Loki

- Ưu: rẻ, đơn giản.
- Nhược: không có lược đồ cột cho luật theo trường; truy vấn gộp phức tạp chậm; không hợp làm kho của SIEM.

## Thông tin thêm

- [NC-3 mục 1](../nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md), HLD mục 4, 8.3, 12, 13.
- Xét lại nếu VM-11 cho thấy text index không đạt 50k EPS trên phần cứng hợp lý và tìm kiếm văn bản là yêu cầu bắt buộc của khách.
