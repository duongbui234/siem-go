package siemctl

import (
	"flag"
	"fmt"
	"io"
)

// newFlags dựng bộ cờ của lệnh con command. Gói flag tự in lỗi và hướng dẫn ra stderr; ở đây nó im, vì lỗi cờ đi ra qua UsageError như mọi
// lỗi dùng sai khác.
func newFlags(command string) *flag.FlagSet {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

// parseFlags đọc args vào flags và cho nhiều nhất most đối số không phải cờ; người gọi lấy chúng bằng flags.Args. Lỗi là *UsageError, kèm
// hướng dẫn dùng.
func parseFlags(flags *flag.FlagSet, args []string, most int) error {
	if err := flags.Parse(args); err != nil {
		return &UsageError{Err: fmt.Errorf("%w; %s", err, usage)}
	}
	if flags.NArg() > most {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(most), usage)}
	}
	return nil
}
