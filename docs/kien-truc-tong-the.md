# Kiến trúc tổng thể mini-siem

**Trạng thái:** Bản nháp 0.1, chờ ddevtk xem xét. Mọi lựa chọn ở đây là **đề xuất của người viết, chưa chốt**, trừ dòng nào ghi "Đã chốt" kèm nguồn. Lựa chọn nào được nhận thì đi qua ADR trong [`adr/`](adr/README.md).

**Thay đổi 12/12/2026 (4):** mục 14.1: ADR-0005..0009 Chấp nhận, thêm ADR-0010. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md`.

**Thay đổi 12/12/2026 (3):** mục 11.2 ghi người phụ trách và hạn của CMP-04, CMP-06, trỏ tới danh sách câu hỏi cho luật sư; mục 14.2 việc 3 đóng. Sửa theo: ticket `.scratch/phase-0/issues/15-giay-phep-va-phap-ly.md`.

**Thay đổi 12/12/2026 (2):** mục 14.1 cập nhật ADR-0001 đến 0004 sang Chấp nhận. Sửa theo: ticket 01 Phase 0.

**Thay đổi 12/12/2026:** bản đầu, viết sau bốn báo cáo nghiên cứu ngày 11/12/2026 trong [`nghien-cuu/`](nghien-cuu/). Sửa theo: không có tài liệu nào trước nó ở tầng này. Chưa sửa theo: [PRD (D1)](plan.md#3-tài-liệu-bắt-buộc) chưa có; `workspace.dsl` (D3) chưa có, sơ đồ ở đây là bản Mermaid tạm.

**Vị trí trong bộ tài liệu:** đây là tầng trên cùng, không chọn container hay thư viện cụ thể. [HLD 03](03-kien-truc-backend.md) chia các khối ở đây thành container, topic và bảng. [LLD 06](06-thiet-ke-chi-tiet/README.md) chia container thành gói, DDL và hành vi khi lỗi. [Quy trình kỹ thuật](quy-trinh-ky-thuat.md) và [quy tắc code](quy-tac-code.md) nói cách làm ra chúng.

**Nguồn:** [kiến trúc các SIEM hàng đầu](nghien-cuu/2026-12-11-kien-truc-siem-hang-dau.md) (gọi tắt NC-1), [Wazuh](nghien-cuu/2026-12-11-wazuh-kien-truc-va-codebase.md) (NC-2), [nền tảng dữ liệu và phát hiện](nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md) (NC-3), [quy trình kỹ thuật và ràng buộc](nghien-cuu/2026-12-11-quy-trinh-ky-thuat-va-rang-buoc.md) (NC-4). Trích dẫn ghi dạng "NC-3 mục 1.7".

---

## Mục lục

1. [Sản phẩm trong một trang](#1-sản-phẩm-trong-một-trang)
2. [Nguyên tắc kiến trúc](#2-nguyên-tắc-kiến-trúc)
3. [Ngữ cảnh hệ thống](#3-ngữ-cảnh-hệ-thống)
4. [Các khối logic](#4-các-khối-logic)
5. [Các luồng chính](#5-các-luồng-chính)
6. [Mô hình dữ liệu khái niệm](#6-mô-hình-dữ-liệu-khái-niệm)
7. [Tầng lưu trữ và hợp đồng của từng tầng](#7-tầng-lưu-trữ-và-hợp-đồng-của-từng-tầng)
8. [Tenant và dạng triển khai](#8-tenant-và-dạng-triển-khai)
9. [Chiến lược thu thập](#9-chiến-lược-thu-thập)
10. [Chiến lược nội dung](#10-chiến-lược-nội-dung)
11. [Ràng buộc](#11-ràng-buộc)
12. [So với Wazuh](#12-so-với-wazuh)
13. [Lộ trình kiến trúc](#13-lộ-trình-kiến-trúc)
14. [Quyết định và việc còn mở](#14-quyết-định-và-việc-còn-mở)

---

## 1. Sản phẩm trong một trang

**mini-siem là gì.** Một SIEM viết bằng Go. Nó nhận log và cảnh báo bảo mật từ nhiều nguồn, chuẩn hoá về OCSF, lưu ClickHouse, cho analyst tra cứu, phát hiện tấn công bằng luật, gom cảnh báo thành vụ việc. Định nghĩa thuật ngữ ở [tong-quan.md](tong-quan.md).

**Cho ai.**

| Người dùng | Họ cần gì | Dạng triển khai |
|---|---|---|
| Đơn vị cung cấp dịch vụ SOC (MSSP, SOCaaS, MDR) | Một cụm phục vụ nhiều khách, cách ly chặt từng khách, nội dung phát hiện dùng chung có tuỳ chỉnh theo khách | Cụm SaaS đa tenant (mục 8) |
| Doanh nghiệp tự vận hành SOC | Cài tại chỗ, dữ liệu không rời mạng nội bộ, cập nhật luật kể cả khi không có Internet | Bản tại chỗ một tenant (mục 8) |
| Khách của ext_edr | Gom cảnh báo EDR cùng log mạng, máy chủ về một hàng đợi | Cả hai dạng; ext_edr là một nguồn (06-2) |

**Định vị.** Khách muốn "một sản phẩm như Wazuh": cài được tại chỗ, có sẵn luật, miễn phí giấy phép thành phần. mini-siem giữ những điểm đó nhưng khác Wazuh ở bốn chỗ, mỗi chỗ là một điểm yếu Wazuh đã ghi nhận (NC-2 mục 9):

1. **Đa tenant là mô hình gốc**, không phải nhóm cấu hình cộng lọc tài liệu. Wazuh không có khái niệm tenant, và một loại index mới (`wazuh-states-*`) đã lọt qua lớp lọc theo nhóm (NC-2 mục 5).
2. **Không đệm trong RAM ở chặng mình kiểm soát.** Wazuh 4.x có bốn điểm có thể bỏ sự kiện; mini-siem chỉ Ack khi Kafka đã ghi bền (NC-2 mục 2.4).
3. **Giữ tương quan theo cửa sổ.** Wazuh 5.0 mất `frequency`/`timeframe` khi chuyển luật sang Sigma trong indexer (NC-2 mục 7). mini-siem biên dịch Sigma correlation sang SQL theo lịch.
4. **Không viết agent riêng ở bản 1.0.** Phần lớn chi phí của Wazuh nằm ở agent đa nền tảng (NC-2, "mini-siem có cần agent riêng"). mini-siem nhận log từ collector mở và về sau quản lý collector đó (mục 9).

**Ngoài phạm vi bản 1.0:** agent kiểu EDR (đó là ext_edr), SOAR, UEBA dùng học máy, AI agent tự quyết, cổng khách hàng tự phục vụ, tương quan luồng có trạng thái (ĐH#10). Mỗi mục đã có chỗ trong kiến trúc để thêm sau.

## 2. Nguyên tắc kiến trúc

Mỗi nguyên tắc có mã NT-xx để HLD, LLD và ADR trích. Một thiết kế làm trái nguyên tắc phải nói rõ vì sao trong ADR của nó.

| Mã | Nguyên tắc | Vì sao | Kiểm bằng |
|---|---|---|---|
| NT-01 | Tenant chỉ lấy từ danh tính kết nối (chứng chỉ, token, dải IP đăng ký), không bao giờ từ nội dung | Nội dung log do bên ngoài kiểm soát; lấy tenant từ đó là mời giả mạo (T-01) | F-03, KT-02 |
| NT-02 | Chỉ xác nhận cho nguồn sau khi dữ liệu đã ghi bền ở Kafka (`acks=all`, `min.insync.replicas=2`); mọi chặng sau Kafka chỉ commit offset sau khi chặng kế đã ghi | Đây là chỗ Wazuh mất dữ liệu (NC-2 mục 2.4); Mimir 3.0 làm đúng như vậy (NC-4 mục 3.1) | F-04, đối soát (mục 5, L12) |
| NT-03 | Chuẩn hoá lúc ghi nhưng luôn giữ bản gốc (`raw_data`, Kafka 72 giờ, Parquet) để parse lại được | Không SIEM lớn nào coi bản chuẩn hoá là bản duy nhất (NC-1 mục 7.2 ý 3) | Golden test, `dlq replay` |
| NT-04 | Mọi thứ đi qua biên là hợp đồng có phiên bản: protobuf, OpenAPI, DDL, phiên bản OCSF, định dạng gói nội dung, hợp đồng ext_edr | Wazuh đổi bảy thứ một lúc và mất đường nâng cấp tại chỗ (NC-2 mục 7) | F-08 (`buf breaking`, `oasdiff`, fixture) |
| NT-05 | Phát hiện theo lịch trên kho là đường chính; đường tức thời chỉ cho luật một sự kiện, có trần, và không nằm trên đường ghi kho | Mọi hãng lớn làm vậy (NC-1 mục 7.2 ý 4); MV gom luật trong đường ghi làm một luật hỏng chặn ghi kho (NC-3 mục 1.5) | ADR-0006, KT-08 |
| NT-06 | Khớp luật sinh **tín hiệu**; tín hiệu thành **cảnh báo** qua nén và giới hạn; tín hiệu cộng dồn thành **điểm rủi ro theo thực thể** | Năm trên tám sản phẩm lớn có tầng này; là cách chính giảm báo sai cho MSSP (NC-1 mục 10.2 ý 1) | ADR-0007, F-07 |
| NT-07 | Nội dung (parser, luật, ánh xạ, danh sách) là mã: nằm trong Git, có test, đóng gói có phiên bản và chữ ký; nội dung nhà cung cấp tách khỏi tuỳ chỉnh của tenant | NC-1 mục 7.2 ý 8 và 10; Wazuh có quy trình Draft → Test → Production (NC-2) | ADR-0008, CI nội dung |
| NT-08 | Thu thập tách khỏi phân tích. Nâng cấp, mở rộng, hỏng hóc ở một phía không kéo phía kia | NC-1 mục 7.2 ý 1 | Kiến trúc container (HLD mục 7) |
| NT-09 | Một binary, nhiều vai trò (`-target`). Cùng một image chạy cụm SaaS lẫn bản tại chỗ | Mimir, Loki, Tempo, Temporal, Teleport làm vậy để khách tự vận hành được (NC-4 mục 3.2) | ADR-0005, F-10 |
| NT-10 | Tầng nóng chạy luật; tầng hồ dữ liệu (Parquet) chỉ để tra cứu ad hoc và khôi phục, không bao giờ chạy luật | Sentinel và Splunk nói thẳng tầng lake không dành cho phát hiện (NC-1 mục 10.2 ý 10) | Hợp đồng tầng (mục 7) |
| NT-11 | Mọi giới hạn (EPS, số luật tức thời, truy vấn đồng thời, thời gian lưu) đi theo gói của tenant, được công bố, và có metric khi chạm | Giới hạn ẩn là nguồn sự cố khó chẩn đoán nhất | NFR-08, mục 14 của HLD |
| NT-12 | "Không mất" phải đo được đầu-cuối bằng đối soát đếm và canary, không dựa vào từng tầng tự báo ổn | Spotify, Uber Chaperone (NC-3 mục 7) | NFR-05, F-04 |
| NT-13 | Một tính năng mới phải khai báo hành vi khi người dùng chỉ có quyền một hoặc vài tenant | Google SecOps có nhiều tính năng chỉ chạy cho người dùng toàn cục (NC-1 mục 10.3) | Review thiết kế (tiêu chí 5 trong quy trình kỹ thuật) |

## 3. Ngữ cảnh hệ thống

```mermaid
flowchart LR
    src["Nguồn log của khách<br/>máy chủ, firewall, ứng dụng, Windows"]
    col["Collector tại khách<br/>OTel Collector, Fluent Bit, rsyslog"]
    ext["ext_edr<br/>cảnh báo EDR"]
    tip["Tình báo mối đe doạ<br/>MISP, TAXII, CSV"]
    hub["Kho nội dung mini-siem<br/>gói luật, parser, GeoIP"]
    siem(("mini-siem"))
    analyst["Analyst, trưởng ca SOC"]
    admin["Quản trị nền tảng, quản trị tenant"]
    notify["Email, chat, webhook, ticket"]
    s3["Object storage<br/>lưu trữ dài hạn, sao lưu"]
    gov["Hệ thống tiếp nhận cảnh báo<br/>của cơ quan chức năng (CMP-11)"]

    src -- "syslog UDP, TCP, TLS, RELP" --> siem
    src --> col
    col -- "HTTP, OTLP, có Ack" --> siem
    ext -- "CEF qua syslog TLS (06-2)" --> siem
    tip -- "IoC" --> siem
    hub -- "gói có chữ ký, trực tuyến hoặc tệp" --> siem
    analyst -- "Web Console, REST" --> siem
    admin -- "Web Console, REST, siemctl" --> siem
    siem -- "thông báo" --> notify
    siem -- "Parquet, bản sao lưu" --> s3
    siem -. "xuất cảnh báo, định dạng chưa rõ" .-> gov
    siem -. "cấu hình, sức khoẻ (OpAMP, sau 1.0)" .-> col
```

| Bên ngoài | Quan hệ | Hợp đồng |
|---|---|---|
| Nguồn log | Gửi trực tiếp hoặc qua collector. Danh tính là chứng chỉ, token hoặc dải IP đăng ký | 06-4 |
| Collector tại khách | Gửi qua HTTP NDJSON hoặc OTLP/HTTP có Ack, có đệm đĩa. Sau 1.0 nhận cấu hình từ mini-siem qua OpAMP | 06-4, 06-11 |
| ext_edr | Gửi cảnh báo dạng CEF qua syslog TLS, một chứng chỉ cho mỗi bản cài ext_edr | 06-2 |
| Kho nội dung | Phát hành gói nội dung có chữ ký. Bản tại chỗ không có Internet nhận gói qua tệp | 06-9 |
| Tình báo mối đe doạ | IoC vào qua Integration Service hoặc REST | 06-6, 06-7 |
| Cơ quan chức năng | Nghị định 333/2026 Điều 7 yêu cầu chủ quản hệ thống chia sẻ cảnh báo với cơ quan có thẩm quyền (NC-4 mục 7.3). Định dạng chưa rõ; để chỗ ở Integration Service | việc mở 7 |

## 4. Các khối logic

Khối là đơn vị trách nhiệm, chưa phải container. Mã K1–K12 dùng chung với HLD; HLD mục 7 cho biết khối nào thành container nào.

```mermaid
flowchart TB
    subgraph thu["Thu thập và nhận"]
        K1["K1 Thu thập<br/>collector tại khách"]
        K2["K2 Nhận<br/>xác thực, Ack, hạn mức"]
    end
    K3[("K3 Bus bền<br/>Kafka")]
    subgraph xl["Xử lý"]
        K4["K4 Pipeline<br/>parse, OCSF, làm giàu, lọc, che"]
        K6["K6 Phát hiện<br/>theo lịch, tức thời, rủi ro"]
    end
    K5[("K5 Kho<br/>ClickHouse nóng, Parquet lạnh")]
    subgraph nv["Nghiệp vụ"]
        K7["K7 Cảnh báo và vụ việc"]
        K8["K8 Tra cứu và điều tra"]
    end
    subgraph dk["Điều khiển"]
        K9["K9 Nội dung"]
        K10["K10 Tenant, nguồn, tài sản, collector"]
        K11["K11 Danh tính, quyền, kiểm toán"]
    end
    K12["K12 Tích hợp<br/>thông báo, TIP, xuất"]
    K13["K13 Tự giám sát<br/>đối soát, canary, sức khoẻ"]

    K1 --> K2 --> K3 --> K4 --> K3
    K3 --> K5
    K3 --> K6
    K5 --> K6
    K6 --> K3
    K3 --> K7
    K5 --> K8
    K9 -.-> K4
    K9 -.-> K6
    K10 -.-> K2
    K10 -.-> K4
    K10 -.-> K1
    K11 -.-> K7
    K11 -.-> K8
    K7 --> K12
    K13 -.-> K2
    K13 -.-> K5
```

| Khối | Làm gì | Không làm gì | Tài liệu |
|---|---|---|---|
| K1 Thu thập | Đọc tệp, Windows Event Log, syslog cục bộ tại máy khách; đệm đĩa; gửi có Ack | Phân tích, phát hiện, phản ứng trên máy | mục 9, 06-11 |
| K2 Nhận | Xác thực danh tính kết nối, ánh xạ ra tenant và nguồn, tách bản ghi, gán định danh, áp hạn mức, ghi Kafka, Ack | Parse nội dung | 06-4 |
| K3 Bus bền | Giữ bản ghi thô 72 giờ, tách các khâu, cho phép phát lại | Lưu lâu dài | HLD mục 9 |
| K4 Pipeline | Chọn parser theo gói nội dung, ánh xạ OCSF, làm giàu (GeoIP, tài sản, IoC), lọc và che trường theo cấu hình tenant | Quyết định cảnh báo | 06-5 |
| K5 Kho | Ghi lô vào ClickHouse không mất không trùng; giữ theo gói lưu trữ; xuất Parquet | Chạy luật trên tầng lạnh | 06-1, 06-5 |
| K6 Phát hiện | Chạy luật theo lịch và tức thời, sinh tín hiệu, nén thành cảnh báo, tính điểm rủi ro thực thể, đối chiếu lùi IoC | Lưu vụ việc | 06-6, 06-10 |
| K7 Cảnh báo và vụ việc | Bỏ trùng cảnh báo, gom vụ việc, SLA, phân công, bằng chứng, suppression do analyst tạo | Chạy luật | 06-7 |
| K8 Tra cứu và điều tra | Ngôn ngữ truy vấn có cấu trúc, ép tenant, giới hạn tài nguyên, việc nền, kiểm toán từng truy vấn, xem theo thực thể | Nhận SQL từ client | 06-8 |
| K9 Nội dung | Kho gói nội dung, kiểm chữ ký, gán theo tenant, ghi đè có kiểm soát, đẩy tới K4 và K6 | Viết luật thay tenant | 06-9 |
| K10 Tenant, nguồn, tài sản, collector | Tenant, gói, nguồn, chứng chỉ, token, tài sản và danh tính có khoảng hiệu lực, đội collector (sau 1.0) | Xác thực người dùng | 06-4, 06-11 |
| K11 Danh tính, quyền, kiểm toán | Người dùng, phiên, MFA, vai trò theo tenant, quyết định phân quyền, kiểm toán chuỗi băm | | 06-8 |
| K12 Tích hợp | Thông báo, nhận IoC, xuất cảnh báo, đẩy vụ việc sang hệ ticket | | 06-7 |
| K13 Tự giám sát | Đối soát đếm đầu-cuối, canary, watermark, sức khoẻ luật và nguồn, log của chính mini-siem vào tenant `platform` | | HLD mục 14, 06-10 mục 7 |

## 5. Các luồng chính

Mã L1–L13 dùng chung với HLD. Bảng dưới là phiên bản một dòng; HLD mục 8 có sơ đồ trình tự và nhánh lỗi.

| Mã | Luồng | Đi qua | Điểm cam kết | HLD |
|---|---|---|---|---|
| L1 | Nhận log | K1 → K2 → K3 | Ack sau khi Kafka ghi đủ `min.insync.replicas` | 8.1 |
| L2 | Chuẩn hoá và làm giàu | K3 → K4 → K3 | Commit `ingest.raw` sau khi `events.norm` đã ghi | 8.2 |
| L3 | Ghi kho | K3 → K5 | Commit `events.norm` sau khi INSERT đủ quorum; công bố watermark | 8.3 |
| L4 | Phát hiện theo lịch | K5 → K6 → K3 | Checkpoint lưu sau khi `signals` và `alert` đã ghi | 8.4 |
| L5 | Khớp tức thời | K3 → K6 → K3 | Commit `events.norm` (nhóm `matcher`) sau khi `signals`/`alert` đã ghi | 8.4 |
| L6 | Rủi ro theo thực thể | K5 (`signals`) → K6 → K3 | Như L4 | 8.4, 06-10 |
| L7 | Cảnh báo thành vụ việc | K3 → K7 → K12 | Upsert theo `alert_id` cùng outbox trong một giao dịch | 8.5 |
| L8 | Tra cứu | K8 → K5 | Kiểm toán ghi xong mới trả kết quả | 8.6 |
| L9 | Đăng nhập, phân quyền, kiểm toán | K11 | Mọi thay đổi có dòng kiểm toán trong cùng giao dịch | 8.7 |
| L10 | Tenant, nguồn, tài sản | K10 → K2, K4 | Outbox rồi đẩy qua luồng `WatchSources` | 8.8 |
| L11 | Phát hành và áp dụng nội dung | K9 → K4, K6 | Gói chỉ được kích hoạt sau khi kiểm chữ ký và test đi kèm | 8.12 |
| L12 | Đối soát và canary | K2, K5 → K13 | Báo `missing` khác 0 thành cảnh báo vận hành | 8.13 |
| L13 | Quản lý collector (sau 1.0) | K10 ↔ K1 | Collector giữ cấu hình tốt gần nhất khi cấu hình mới hỏng | 8.14 |

Lưu trữ dài hạn và khôi phục từ Parquet (HLD 8.11) và nhận cảnh báo ext_edr (HLD 8.9) là biến thể của L3 và L1.

## 6. Mô hình dữ liệu khái niệm

```mermaid
flowchart LR
    rr["Bản ghi thô<br/>RawRecord"] --> ev["Sự kiện<br/>OCSF, bảng events"]
    ev --> sg["Tín hiệu<br/>mỗi lần khớp luật"]
    sg --> al["Cảnh báo<br/>alert_id tất định"]
    sg --> rk["Điểm rủi ro<br/>theo thực thể, N ngày"]
    rk --> al
    al --> cs["Vụ việc"]
    en["Thực thể<br/>user, host, ip, process, domain"] -.-> sg
    en -.-> rk
    en -.-> cs
```

| Khái niệm | Định nghĩa | Khoá | Ở đâu |
|---|---|---|---|
| Bản ghi thô | Một đơn vị log như nguồn gửi, kèm danh tính kết nối và thời điểm nhận | `event_id` (06-1 mục 3.1) | Kafka `ingest.raw` 72 giờ |
| Sự kiện | Bản ghi thô đã chuẩn hoá theo một lớp OCSF; parse lỗi vẫn là sự kiện (Base Event) | `event_id` | ClickHouse `events` |
| Tín hiệu | Một lần một luật khớp một thực thể. Rẻ, không ai phải xử lý từng cái | `signal_id` = băm của (tenant, luật, phiên bản, thực thể, cửa sổ hoặc `event_id`) | ClickHouse `signals` |
| Cảnh báo | Thứ analyst phải xem. Sinh từ tín hiệu của luật ở chế độ cảnh báo, hoặc từ luật rủi ro | `alert_id` (06-1 mục 3.3) | PostgreSQL `alertcase` |
| Điểm rủi ro | Tổng `risk_score` của tín hiệu trên một thực thể trong cửa sổ trượt, kèm số tactic MITRE khác nhau | (tenant, thực thể, cửa sổ) | Tính khi chạy luật rủi ro, không lưu riêng |
| Vụ việc | Nhóm cảnh báo cùng thực thể trong cửa sổ gộp, có người xử lý và SLA | `case_id` | PostgreSQL `alertcase` |
| Thực thể | Đối tượng được theo dõi: `user`, `host`, `ip`, `proc`, `domain`, `file`. Dạng `{loại}:{giá trị chuẩn hoá}` | `entity_key` | Cột trong `signals`, cảnh báo, vụ việc |
| Ngữ cảnh thực thể | Tài sản, người dùng, mức quan trọng, chủ sở hữu, có khoảng hiệu lực `valid_from`/`valid_to` | (tenant, `entity_key`, `valid_from`) | PostgreSQL `registry`, nạp vào K4 |
| Gói nội dung | Tập parser, luật, ánh xạ, danh sách có phiên bản SemVer và chữ ký | (kênh, tên gói, phiên bản) | PostgreSQL `content`, object storage |

**Đổi tên so với HLD 0.1.** Bảng `signals` ở HLD 0.1 là đầu ra của materialized view luật tức thời. HLD 0.2 bỏ MV đó (ADR-0006), nên `signals` từ nay mang đúng nghĩa tầng tín hiệu ở trên, cho cả luật tức thời lẫn luật theo lịch. NC-1 mục 10.2 ý 1 đã chỉ ra chỗ trùng tên này.

## 7. Tầng lưu trữ và hợp đồng của từng tầng

| Tầng | Lưu gì | Ai đọc | Cam kết | Không làm |
|---|---|---|---|---|
| Kafka | Bản ghi thô 72 giờ, sự kiện chuẩn hoá 24 giờ, tín hiệu, cảnh báo | Các khâu xử lý | Phát lại được trong thời gian lưu | Truy vấn của người dùng |
| ClickHouse nóng (đĩa local) | `events`, `signals`, `ioc` của gói lưu trữ hiện hành | Luật, tra cứu, điều tra | Luật chỉ chạy ở đây. Tra cứu 24 giờ p95 < 3 s (NFR-06) | |
| ClickHouse ấm (volume S3 qua `TTL … TO VOLUME`, sau Phase 7) | Phần cũ của gói dài | Tra cứu | Tra cứu được, chậm hơn; không chạy luật | Luật theo lịch |
| Hồ dữ liệu Parquet trên object storage | Bản xuất theo `(tenant, ngày)`, danh mục có SHA-256 | Việc nền khôi phục | Đọc được trong ít nhất 24 tháng (CMP-02) | Chạy luật; tra cứu trực tiếp ở bản 1.0 |
| PostgreSQL | Dữ liệu điều khiển, cảnh báo, vụ việc, kiểm toán | Dịch vụ sở hữu schema | RPO ≤ 5 phút, RTO ≤ 1 giờ (NFR-10) | Sự kiện |

**Gói lưu trữ tối thiểu theo ràng buộc pháp lý (đề xuất, chờ luật sư, việc mở 1):** gói mặc định cho tenant Việt Nam giữ sự kiện tra cứu được ít nhất 12 tháng (nóng cộng ấm hoặc Parquet), có giữ pháp lý (legal hold) tới 24 tháng. Tenant gắn cờ PCI có 90 ngày gần nhất ở tầng nóng (CMP-02, CMP-03).

Khi một tenant chuyển một nguồn sang "chỉ lưu dài hạn", console phải báo rằng luật trên nguồn đó sẽ ngừng chạy, như Sentinel đang làm (NC-1 mục 10.2 ý 10).

## 8. Tenant và dạng triển khai

**Mô hình tenant.**

- **Tenant** là đơn vị cách ly: dữ liệu, luật, hạn mức, khoá mã hoá, thời gian lưu, vùng dữ liệu (`data_region`). Slug bất biến.
- **Tổ chức MSSP** là chủ một cụm và có analyst được cấp quyền trên nhiều tenant. Quyền luôn theo từng tenant. Truy vấn nhiều tenant trả từng dòng có nhãn tenant và **không** gộp thống kê chéo tenant mặc định (NC-1 mục 10.2 ý 12).
- **Tenant `platform`** là tenant nội bộ, nhận log của chính mini-siem và sự kiện canary.
- Thuộc tính `data_region` theo tenant: tenant Việt Nam chỉ được đặt vào cụm, bản sao lưu và object storage ở Việt Nam (CMP-01).

**Dạng triển khai.** Cùng một image, cùng một binary `mini-siem` (ADR-0005); khác nhau ở cấu hình và số bản chạy.

| Dạng | Cho ai | Cách chạy | Tenant |
|---|---|---|---|
| Lab | Phát triển, CI | Docker Compose một node, `-target=all` | Nhiều, giả lập |
| Tại chỗ một tenant | Doanh nghiệp tự vận hành, khách ext_edr | Docker Compose hoặc Kubernetes nhỏ; vài tiến trình, mỗi tiến trình một nhóm target | Một tenant cố định, cộng `platform` |
| SaaS đa tenant | MSSP | Kubernetes + Helm; mỗi target một Deployment | Nhiều |
| Silo | Khách rất lớn trong cụm MSSP (ĐH#8) | Như SaaS, nhưng ClickHouse và topic riêng cho một tenant | Một tenant trên tài nguyên riêng, điều khiển dùng chung |
| Không Internet | Tại chỗ trong mạng cách ly | Như tại chỗ; gói nội dung và bản cập nhật nhận qua tệp có chữ ký | Một |

Bản tại chỗ dùng đúng mô hình đa tenant với một tenant, không có nhánh mã riêng. Cách này giữ một đường test và một đường nâng cấp.

## 9. Chiến lược thu thập

**Quyết định đề xuất (ADR-0009):** bản 1.0 không có agent riêng. Sau 1.0 có "mini-siem collector": một bản build OpenTelemetry Collector rút gọn, quản lý từ xa qua OpAMP. Không bao giờ làm agent kiểu EDR, vì đó là ext_edr.

| Bước | Khi nào | mini-siem cung cấp | Điều kiện để sang bước sau |
|---|---|---|---|
| 1. Collector mở, cấu hình mẫu | Phase 2 tới 1.0 | Cấu hình mẫu đã kiểm thử cho OTel Collector (khuyến nghị), Fluent Bit, rsyslog; có bật đệm đĩa và gửi qua HTTP có Ack. Vector chỉ qua sink HTTP | Có khách cần quản lý tập trung từ 50 máy trở lên |
| 2. mini-siem collector có quản lý | Sau 1.0 (Phase 9, 06-11) | Bản build OTel Collector chỉ gồm receiver cần thiết, chạy dưới Supervisor; máy chủ OpAMP trong K10; chứng chỉ client cấp lúc đăng ký; cấu hình theo nhóm; sức khoẻ; cài và nâng cấp bằng MSI, deb, rpm từ kho gói riêng | OpAMP Supervisor hỗ trợ packages (issue #47272, #33947) thì chuyển nâng cấp sang OpAMP |
| 3. FIM, inventory | Khi khách yêu cầu | Thử theo thứ tự: osquery cùng receiver `osquery`; receiver Go tự viết (theo dõi tệp, băm SHA-256, danh sách gói) | |
| Không làm | | Quét lỗ hổng trên máy, SCA, phản ứng chủ động (cô lập máy, diệt tiến trình) | Cần phản ứng trên máy thì dùng ext_edr |

**Vì sao không làm như Wazuh (agent riêng ngay từ đầu):**

- Phần lớn chi phí bảo trì Wazuh nằm ở agent: nhiều hệ điều hành, PKI, nâng cấp từ xa, kênh legacy (NC-2).
- OTel Collector đã lo được thu log tệp, Windows Event Log, đệm đĩa bền (NC-3 mục 4.1).
- OpAMP còn Beta và Supervisor còn alpha (NC-3 mục 4.2), nên chờ tới sau 1.0 vừa giảm rủi ro vừa không chặn lõi SIEM.

**Vì sao không chọn Vector làm collector có quản lý:** nguồn `syslog` và `socket` của Vector không có Ack đầu-cuối, và Vector không có giao thức quản lý đội tương đương OpAMP (NC-3 mục 4.3). Khách đã dùng Vector vẫn gửi được qua sink HTTP.

**Giới hạn công bố:** cam kết "không mất" bắt đầu từ Ack của Ingest Gateway. Syslog UDP, TCP và TLS không có Ack ứng dụng (HLD mục 2).

## 10. Chiến lược nội dung

Nội dung là phần khách mua ngoài phần mềm. Nó đổi nhanh hơn phần mềm, nên có vòng đời, phiên bản và kênh phát hành riêng (ADR-0008, LLD 06-9).

| Loại | Ví dụ | Ai dùng |
|---|---|---|
| Parser | `sshd`, `cef`, `fortigate`, `windows-security` | K4 |
| Ánh xạ | Trường nguồn → OCSF; Sigma `logsource` → `class_uid`; trường Sigma → cột | K4, K6 |
| Luật | Sigma, SQL theo lịch, luật rủi ro, luật chuyển tiếp | K6 |
| Danh sách | Dải IP máy quét lỗ hổng, tài khoản dịch vụ, tên miền tin cậy | K4, K6 (ngoại lệ dùng chung) |
| Dữ liệu tham chiếu | GeoIP, ánh xạ MITRE ATT&CK | K4, K8 |

**Quy tắc:**

1. Mỗi gói có SemVer riêng, tách khỏi phiên bản phần mềm. Gói khai báo phiên bản phần mềm và phiên bản OCSF tối thiểu nó cần.
2. Gói được ký. K9 từ chối gói sai chữ ký hoặc thiếu test.
3. Nội dung nhà cung cấp (`vendor`) không bị tenant sửa trực tiếp. Tenant ghi đè qua lớp `override` (tham số, ngoại lệ, mức độ, chế độ). Khi nhà cung cấp phát hành bản mới, luật đã ghi đè được đánh dấu "có cập nhật" và không bị ghi đè tự động (NC-1 mục 10.2 ý 4).
4. Mỗi luật có MITRE ATT&CK, `risk_score`, chế độ (`alert`, `signal`), mẫu dương tính và âm tính. CI nạp mẫu qua chính Normalizer vào ClickHouse thật rồi chạy luật (NC-3 mục 5.4).
5. Luật tham chiếu trường không có ánh xạ OCSF thì bị từ chối lúc biên dịch (NC-2, "Nên học" ý 1).
6. Bản tại chỗ không có Internet nhận gói qua tệp `.siempack` có chữ ký, cùng đường kiểm như trực tuyến.

## 11. Ràng buộc

### 11.1 Kỹ thuật và tổ chức

| Ràng buộc | Hệ quả |
|---|---|
| Go 1.27 là bản được hỗ trợ cũ nhất từ 19/08/2026; Go 1.25 đã hết vá bảo mật (NC-4 mục 2.7) | `go.mod` và HLD đổi sang 1.27; CI báo lỗi khi toolchain hết hỗ trợ |
| Thành phần bên thứ ba có giấy phép cho phép tự vận hành và phân phối lại | Apache Kafka (Apache 2.0); không dùng Redpanda vì giới hạn 50 nhân và điều khoản dịch vụ (NC-3 mục 3.4) |
| Mọi thành phần chạy được trong Compose một node | Lab, CI E2E, bản tại chỗ nhỏ |
| Tài liệu ext_edr là tài liệu nội bộ | Chỉ trích số mục, không chép nội dung |
| Bản tại chỗ phải chạy không cần Internet | Không phụ thuộc dịch vụ cloud bắt buộc; gói nội dung và cập nhật nhận qua tệp |

### 11.2 Pháp lý và tuân thủ

Danh sách CMP-xx lấy từ NC-4 mục G. Phần pháp lý Việt Nam dựa một phần vào bản đăng lại, **phải có luật sư xác nhận** trước khi trích trong tài liệu bán hàng hay hợp đồng (việc mở 1).

**Mốc pháp lý CMP-04 và CMP-06:** người phụ trách **ddevtk**, hạn có câu trả lời của luật sư **trước Phase 7** (trước tenant beta đầu tiên). Câu hỏi ở [phap-ly/cau-hoi-luat-su.md](phap-ly/cau-hoi-luat-su.md).

| Mã | Ràng buộc | Nguồn | Ảnh hưởng thiết kế |
|---|---|---|---|
| CMP-01 | Dữ liệu cá nhân và dữ liệu người dùng tạo ra của khách Việt Nam lưu tại Việt Nam | NĐ 333/2026 Điều 19 | `data_region` theo tenant; không sao lưu ra ngoài khi chưa có đánh giá chuyển dữ liệu (CTIA) |
| CMP-02 | Nhật ký truy xuất được ≥ 12 tháng; dữ liệu lưu theo yêu cầu ≥ 24 tháng | NĐ 333/2026 Điều 16, 20 | Gói lưu trữ mặc định, giữ pháp lý, định dạng đọc được ≥ 24 tháng |
| CMP-03 | 3 tháng gần nhất sẵn sàng tra cứu với khách có dữ liệu thẻ | PCI DSS v4.0.1 mục 10.5.1 | Tầng nóng ≥ 90 ngày cho tenant gắn cờ PCI |
| CMP-04 | Kinh doanh sản phẩm (và có thể dịch vụ) giám sát an ninh mạng cần giấy phép | Luật ANM 116/2025 Điều 28–29, NĐ 332/2026 | Mốc pháp lý trước khi có tenant beta trả phí (Phase 7) |
| CMP-05 | Hệ thống SaaS của mini-siem phải được xác định cấp độ và áp biện pháp tương ứng | Luật ANM 116/2025 Điều 8, NĐ 331/2026 | Đưa vào D5; thiết kế kiểm soát cho cấp dự kiến |
| CMP-06 | mini-siem là bên xử lý dữ liệu cá nhân: thoả thuận xử lý dữ liệu (DPA), DPIA tiền kiểm tại A05 | Luật BVDLCN 91/2025, NĐ 356/2025 | Hồ sơ DPIA dựa trên luồng dữ liệu ở mục 5 |
| CMP-07 | Xoá theo yêu cầu trong 20–30 ngày; huỷ khi hợp đồng kết thúc | NĐ 356/2025 | Phân vùng theo `(storage_class, ngày)` và khoá mã hoá theo tenant để xoá bằng cách huỷ khoá |
| CMP-08 | Thông báo vi phạm dữ liệu cá nhân; lưu hồ sơ 5 năm | NĐ 356/2025 | Runbook sự cố; kiểm toán sự cố giữ ≥ 5 năm |
| CMP-09 | Ghi nhật ký người dùng và quản trị, kiểm soát tài khoản đặc quyền | NĐ 333/2026 Điều 6; ISO 27001 A.8.15–8.17 | Kiểm toán chuỗi băm, đồng bộ NTP, MFA cho quản trị |
| CMP-10 | Báo cáo lỗ hổng bị khai thác trong 24 và 72 giờ khi bán vào EU | EU CRA | Quy trình PSIRT, SBOM, công bố thời gian hỗ trợ |
| CMP-11 | Chia sẻ cảnh báo với cơ quan có thẩm quyền (nhu cầu của khách) | NĐ 333/2026 Điều 7 | Integration Service có kênh xuất; định dạng chưa rõ |

## 12. So với Wazuh

Bảng so với Wazuh 4.14 và 5.0-rc2 (NC-2). Cột cuối nói mini-siem học gì hoặc tránh gì.

| Chủ đề | Wazuh | mini-siem | Lý do |
|---|---|---|---|
| Thu thập | Agent riêng nhiều nền tảng, kênh 1514 (4.x) hoặc HTTPS 1517 có JWT (5.0) | Collector mở; collector có quản lý qua OpAMP sau 1.0 | Mục 9 |
| Độ bền | Đệm RAM ở agent, remoted, analysisd; có thể bỏ sự kiện ở bốn điểm | Ack sau Kafka; đối soát đầu-cuối | NT-02, NT-12 |
| Back-pressure | 5.0 trả `503` | `429` hoặc `503` kèm `Retry-After` ở HTTP; ngừng đọc socket ở TCP | Học từ Wazuh 5.0 |
| Chuẩn hoá | Decoder XML (4.x); engine C++ chuẩn hoá về WCS (5.0) | Parser Go là nội dung có phiên bản, đầu ra OCSF | NT-03, NT-07 |
| Phát hiện | Luật XML trong analysisd (4.x); Sigma trong indexer, không còn tương quan (5.0) | Sigma và SQL theo lịch, có correlation; luật một sự kiện tức thời ngoài đường ghi | NT-05 |
| Đa tenant | Không có; nhóm agent cộng DLS | Tenant gốc, ép ở mọi lớp | NT-01 |
| HA điều khiển | Một master, không có failover được ghi | Dịch vụ không trạng thái, trạng thái ở PostgreSQL HA | HLD mục 13 |
| Nâng cấp | 4.x lên 5.0 không nâng tại chỗ được | Expand → migrate → contract; đọc được dữ liệu cũ ≥ 24 tháng | NT-04 |
| Nội dung | Ruleset trong repo, quy trình Draft → Test → Production, logtest | Gói có chữ ký, CI nạp mẫu vào ClickHouse thật | Học từ Wazuh |
| Tài liệu thiết kế | Design doc theo module trong repo | HLD, LLD, ADR, RFC trong repo | Học từ Wazuh |

## 13. Lộ trình kiến trúc

Lộ trình theo [plan.md mục 4](plan.md#4-kế-hoạch-phase); kế hoạch chi tiết ở [07](07-ke-hoach-trien-khai.md). Bảng dưới chỉ ghi khối nào xuất hiện ở phase nào.

| Phase | Khối mới hoặc đổi lớn |
|---|---|
| 0 | Nguyên tắc, ADR-0001..0009, quy trình kỹ thuật, quy tắc code, khung repo một binary |
| 1 | K2 (TLS), K3, K4 (sshd), K5, K6 tối thiểu (một luật theo lịch, tín hiệu và cảnh báo), K7 tối thiểu, K13 đối soát đếm |
| 2 | K2 đủ kênh, hạn mức; K10 Registry; cấu hình mẫu OTel Collector |
| 3 | K4 đủ parser theo gói nội dung, lọc và che; K5 text index, quorum |
| 4 | K8, K11, Web Console |
| 5 | K6 đầy đủ: bộ khớp tức thời, Sigma và correlation, tầng rủi ro, giới hạn cảnh báo; K9 phát hành nội dung |
| 6 | K7 đầy đủ, K12, ext_edr qua CEF |
| 7 | HA, tầng ấm, Parquet, bản tại chỗ có trình cài, gói không Internet |
| 8 | Phát hành 1.0 |
| 9 (sau 1.0) | K1 mini-siem collector, máy chủ OpAMP (06-11) |

## 14. Quyết định và việc còn mở

### 14.1 ADR liên quan

| ADR | Nội dung | Trạng thái |
|---|---|---|
| [0001](adr/0001-clickhouse-kho-su-kien.md) | ClickHouse là kho sự kiện duy nhất | Chấp nhận (ddevtk, 12/12/2026) |
| [0002](adr/0002-ocsf-mo-hinh-su-kien.md) | OCSF là mô hình ngữ nghĩa và hợp đồng của sự kiện | Chấp nhận (ddevtk, 12/12/2026) |
| [0003](adr/0003-tenant-tu-danh-tinh-ket-noi.md) | Tenant từ danh tính kết nối | Chấp nhận (ddevtk, 12/12/2026) |
| [0004](adr/0004-kafka-va-postgresql.md) | Apache Kafka làm bus, PostgreSQL làm kho điều khiển | Chấp nhận (ddevtk, 12/12/2026) |
| [0005](adr/0005-mot-binary-nhieu-target.md) | Một binary, nhiều target | Chấp nhận (ddevtk, 12/12/2026) |
| [0006](adr/0006-bo-khop-tuc-thoi-bang-go.md) | Luật tức thời bằng bộ khớp Go đọc Kafka, bỏ MV gom luật | Chấp nhận (ddevtk, 12/12/2026) |
| [0007](adr/0007-tang-tin-hieu-va-rui-ro.md) | Tầng tín hiệu và điểm rủi ro theo thực thể | Chấp nhận (ddevtk, 12/12/2026) |
| [0008](adr/0008-goi-noi-dung-co-chu-ky.md) | Nội dung là gói có phiên bản và chữ ký | Chấp nhận (ddevtk, 12/12/2026) |
| [0009](adr/0009-chien-luoc-thu-thap.md) | Không agent riêng ở 1.0; collector OTel quản lý bằng OpAMP sau 1.0 | Chấp nhận (ddevtk, 12/12/2026) |
| [0010](adr/0010-mot-cum-postgresql-schema-theo-dich-vu.md) | Một cụm PostgreSQL, mỗi dịch vụ một schema và một role | Chấp nhận (ddevtk, 12/12/2026) |

### 14.2 Việc còn mở

| # | Việc | Ảnh hưởng | Hạn |
|---|---|---|---|
| 1 | Luật sư xác nhận CMP-01..11 (câu hỏi ở [phap-ly/cau-hoi-luat-su.md](phap-ly/cau-hoi-luat-su.md), ddevtk phụ trách), đặc biệt: SaaS SIEM là "sản phẩm" hay "dịch vụ" giám sát theo NĐ 332/2026; xung đột giữa xoá dữ liệu 20–30 ngày và lưu 12–24 tháng | Gói lưu trữ, mốc giấy phép, hợp đồng mẫu | Trước Phase 7 |
| 2 | Mô hình giá (theo GB, theo tài sản, theo gói) | Mức ưu tiên của lọc trước kho ở K4 | Trước Phase 3 |
| 3 | ~~Ghim phiên bản OCSF.~~ Đã chốt OCSF 1.10.0 (ADR-0002, 12/12/2026) | Mapping, Sigma, xuất ra ngoài | Xong |
| 4 | Có bán vào EU không | CMP-10 | Trước Phase 8 |
| 5 | Ngưỡng để làm bước 2 của mục 9: bao nhiêu khách cần collector có quản lý | Phase 9 | Sau beta |
| 6 | Tách cụm theo `data_region` hay một cụm nhiều vùng | Triển khai SaaS | Trước Phase 7 |
| 7 | Định dạng chia sẻ cảnh báo với cơ quan chức năng (CMP-11) | K12 | Khi có khách yêu cầu |
| 8 | Có cần cổng khách hàng tự phục vụ ở 1.x (ĐH#11) | K8, K11 | Sau 1.0 |
