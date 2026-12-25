// Package powercut là bài cắt điện của kiểu một máy (LLD 05 mục 3.9): cả bản cài chạy trong một máy ảo, và
// "cắt điện" là SIGKILL tiến trình QEMU. Khác kill -9 tiến trình siem-go: ở đó hệ điều hành vẫn ghi nốt phần
// đang nằm trong bộ nhớ đệm, nên quên fsync cũng không ai thấy.
//
// Tệp này chỉ dựng và soát dòng lệnh QEMU, nên test của nó chạy cùng make test. Phần còn lại mang tag
// powercut và cần /dev/kvm: make powercut ROUNDS=20 SEED=7.
package powercut

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// memoryMiB và cpus là cỡ máy ảo. 4 GB đủ cho bốn container: đo ở docs/thiet-ke/05-doi-soat-va-ban-luu.md mục 7.
const (
	memoryMiB = 4096
	cpus      = 4
)

// machine là phần của dòng lệnh QEMU khác nhau giữa các lần bật.
type machine struct {
	disk string // tệp qcow2 mà máy ảo ghi vào
	// console là tệp nhận màn hình nối tiếp, để đọc khi máy không lên.
	console string
	// ssh và ingest là hai cổng trên 127.0.0.1 của máy chủ, chuyển vào cổng 22 và 8445 của máy ảo.
	ssh, ingest int
	// seed là URL cho cloud-init, có dấu / ở cuối; rỗng khi ổ đã qua cloud-init.
	seed string
}

// args trả tham số của qemu-system-x86_64.
//
// cache=writeback là chỗ quyết định bài có nghĩa hay không: máy ảo ra lệnh đẩy (flush) thì QEMU gọi fdatasync,
// còn thứ máy ảo chưa ghi ra ổ thì nằm trong RAM của nó và mất cùng tiến trình. cache=unsafe bỏ qua lệnh đẩy;
// -snapshot vứt mọi thứ đã ghi. Cả hai làm bài nói sai, nên checkArgs từ chối.
func (m machine) args() []string {
	a := []string{
		"-enable-kvm", "-cpu", "host", "-smp", fmt.Sprint(cpus), "-m", fmt.Sprint(memoryMiB),
		"-display", "none", "-monitor", "none", "-serial", "file:" + m.console,
		"-drive", "file=" + m.disk + ",if=virtio,format=qcow2,cache=writeback",
		"-netdev", fmt.Sprintf("user,id=n,hostfwd=tcp:127.0.0.1:%d-:22,hostfwd=tcp:127.0.0.1:%d-:8445", m.ssh, m.ingest),
		"-device", "virtio-net-pci,netdev=n",
	}
	if m.seed != "" {
		a = append(a, "-smbios", "type=1,serial=ds=nocloud;s="+m.seed)
	}
	return a
}

// checkArgs từ chối một dòng lệnh QEMU không giữ đúng nghĩa của fsync. Nó soát dòng lệnh thật đọc từ /proc
// chứ không soát kết quả của args: người sau có thể thêm tham số ở chỗ khác.
func checkArgs(args []string) error {
	var errs []error
	drives := 0
	for i, a := range args {
		name := "-" + strings.TrimLeft(a, "-") // QEMU nhận cả -snapshot lẫn --snapshot
		if name == "-snapshot" {
			errs = append(errs, errors.New("qemu runs with -snapshot: nothing it writes survives, so every round would look like total loss"))
		}
		if (name != "-drive" && name != "-blockdev" && name != "-hda") || i+1 == len(args) {
			continue
		}
		drives++
		opts := strings.Split(args[i+1], ",")
		for _, bad := range []string{"cache=unsafe", "cache.no-flush=on", "snapshot=on"} {
			if slices.Contains(opts, bad) {
				errs = append(errs, fmt.Errorf("qemu drive has %s: fsync inside the guest would mean nothing", bad))
			}
		}
		if !slices.Contains(opts, "cache=writeback") {
			errs = append(errs, errors.New("qemu drive does not say cache=writeback"))
		}
	}
	if drives != 1 {
		errs = append(errs, fmt.Errorf("qemu has %d drives, want exactly 1", drives))
	}
	return errors.Join(errs...)
}
