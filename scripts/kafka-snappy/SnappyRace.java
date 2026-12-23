import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.xerial.snappy.Snappy;

/**
 * SnappyRace tái hiện lỗi 618 của snappy-java (xerial/snappy-java#618): trên image Alpine, nhiều
 * luồng cùng giải nén lần đầu thì tiến trình Java chết với {@code recursive_init_error}. Broker
 * Kafka giải nén bằng thư viện đó khi nhận khối snappy, nên một client là đủ làm sập broker
 * (ADR-0038, TD-25).
 *
 * Không biên dịch riêng: scripts/kafka-snappy-check.sh biên dịch bằng image JDK rồi chạy lặp bằng
 * Java và thư viện nằm trong chính image Kafka đang kiểm.
 */
public class SnappyRace {
    private static final int THREADS = 4;

    /**
     * main nén một khối rồi thả bốn luồng cùng giải nén nó, mỗi luồng một lần. Mỗi lần chạy chương
     * trình là một JVM mới, vì lỗi chỉ có ở lần giải nén đầu tiên của tiến trình.
     *
     * Nén trước ở luồng chính là cố ý: thư viện nạp xong ở đó, còn đường giải nén thì chưa chạy lần
     * nào, và cuộc đua là ở biến tĩnh của đường đó. Các luồng quay chờ cùng một mốc giờ thay vì
     * chờ khoá, vì đánh thức lần lượt từng luồng làm chúng tới lệch nhau và lỗi không còn ra.
     *
     * Mã thoát 0 khi cả bốn giải đúng; 1 khi một luồng ném ngoại lệ hay giải sai; JVM chết vì lỗi
     * của thư viện thì mã thoát do hệ điều hành đặt (134 với SIGABRT).
     */
    public static void main(String[] args) throws Exception {
        String data = ".".repeat(2701);
        byte[] compressed = Snappy.compress(data.getBytes(StandardCharsets.UTF_8));
        long startTime = System.nanoTime() + 100_000_000L;
        AtomicInteger failed = new AtomicInteger();
        Thread[] threads = new Thread[THREADS];
        for (int i = 0; i < THREADS; i++) {
            threads[i] = new Thread(() -> {
                while (System.nanoTime() < startTime) {
                    // Quay chờ: xem comment của main.
                }
                try {
                    if (Snappy.uncompress(compressed).length != data.length()) {
                        failed.incrementAndGet();
                    }
                } catch (Throwable e) {
                    e.printStackTrace();
                    failed.incrementAndGet();
                }
            });
            threads[i].start();
        }
        for (Thread t : threads) {
            t.join();
        }
        System.exit(failed.get() == 0 ? 0 : 1);
    }
}
