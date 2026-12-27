// Tiến độ trực tiếp của một câu tìm đang chờ hay đang chạy (LLD 08 mục 3.4). Không có tệp này thì trang tự tải lại
// bằng <meta> trong <noscript>. CSP không cho script viết trong trang, nên địa chỉ luồng nằm ở thuộc tính data-.
"use strict";
(() => {
  const box = document.getElementById("progress");
  if (!box) return;
  const state = document.getElementById("state");
  const counts = document.getElementById("counts");
  const bar = box.querySelector("progress");

  const source = new EventSource(box.dataset.events);
  source.addEventListener("progress", (event) => {
    const now = JSON.parse(event.data);
    // Đã bấm huỷ thì giữ chữ "đang huỷ" máy chủ đã viết.
    if (!box.dataset.canceling) state.textContent = now.state === "queued" ? "đang chờ" : "đang chạy";
    if (now.rows_total > 0) {
      bar.max = now.rows_total;
      bar.value = now.rows_read;
      counts.textContent = `đã đọc ${now.rows_read} / ${now.rows_total} dòng`;
    }
  });
  // Có kết cục: tải lại để máy chủ dựng bảng.
  source.addEventListener("done", () => {
    source.close();
    location.reload();
  });
  // Mạng đứt thì EventSource tự nối lại. Máy chủ từ chối hẳn (hết phiên, quá nhiều luồng) thì nó thôi: tải lại trang
  // để thấy đúng tình trạng.
  source.addEventListener("error", () => {
    if (source.readyState === EventSource.CLOSED) setTimeout(() => location.reload(), 3000);
  });
})();
