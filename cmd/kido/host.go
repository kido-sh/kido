package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/runtime"
)

func ctrHostCaps(ctx context.Context, args []string) int {
	fs := ctrFlags("host caps", "[OPTIONS]")
	format := fs.String("format", "", "format output with a Go template or 'json'")
	fs.StringVar(format, "f", "", "format output with a Go template or 'json'")
	if err := fs.Parse(args); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	caps := runtime.ProbeHostTarget().FilterForArch()
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "    ")
		if err := enc.Encode(caps); err != nil {
			return ctrFail(err)
		}
		return 0
	}
	if *format != "" {
		f, err := ctrNewFormatter(os.Stdout, *format, nil)
		if err != nil {
			return ctrFail(err)
		}
		if err := f.Row(caps); err != nil {
			return ctrFail(err)
		}
		return 0
	}
	writeHostCapsText(os.Stdout, caps)
	return 0
}

func writeHostCapsText(w io.Writer, caps *engine.TargetDescriptor) {
	caps = caps.FilterForArch()
	fmt.Fprintf(w, "Target: %s\n", caps.TargetString())
	fmt.Fprintf(w, "Schema: %s\n", caps.Schema)
	if len(caps.Provides) > 0 {
		fmt.Fprintln(w, "\nProvides:")
		writeTargetMapText(w, caps.Provides)
	}
	if len(caps.SnapshotPinned) > 0 {
		fmt.Fprintln(w, "\nSnapshot Pinned:")
		writeTargetMapText(w, caps.SnapshotPinned)
	}
}

func writeTargetMapText(w io.Writer, m map[string]any) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, k := range keys {
		fmt.Fprintf(tw, "  %s\t%s\n", k, formatTargetVal(m[k]))
	}
	tw.Flush()
}

func formatTargetVal(v any) string {
	switch x := v.(type) {
	case string:
		return runtime.Sanitize(x)
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case []string:
		clean := make([]string, len(x))
		for i, s := range x {
			clean[i] = runtime.Sanitize(s)
		}
		return strings.Join(clean, ", ")
	case []int64:
		parts := make([]string, len(x))
		for i, n := range x {
			parts[i] = strconv.FormatInt(n, 10)
		}
		return strings.Join(parts, ", ")
	case []int:
		parts := make([]string, len(x))
		for i, n := range x {
			parts[i] = strconv.Itoa(n)
		}
		return strings.Join(parts, ", ")
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = formatTargetVal(e)
		}
		return strings.Join(parts, ", ")
	default:
		return runtime.Sanitize(fmt.Sprint(v))
	}
}
