package main

import (
	"reflect"
	"testing"
)

func TestNormalizeCommand(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"run", "reverse", "--protocol", "tcp"}, []string{"-mode", "reverse", "--protocol", "tcp"}},
		{[]string{"server", "-history-file", "h.db"}, []string{"-mode", "server", "-history-file", "h.db"}},
		{[]string{"eval"}, []string{"-mode", "eval"}},
		{[]string{"agent-test", "-agent", "builtin"}, []string{"-mode", "agent-test", "-agent", "builtin"}},
		{[]string{"-mode", "http"}, []string{"-mode", "http"}},
		{[]string{"run"}, []string{"-help"}},
	} {
		if got := normalizeCommand(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%v: got %v want %v", tc.in, got, tc.want)
		}
	}
}
