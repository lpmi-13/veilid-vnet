package main

import (
	"fmt"
	"strconv"
	"strings"
)

// labels is a flat name, value, name, value... list.
type labels []string

func (l labels) clone() labels { return append(labels(nil), l...) }

// writer builds the Prometheus text format. Every series carries node.
type writer struct {
	node string
	b    strings.Builder
	seen map[string]bool
}

func newWriter(node string) *writer { return &writer{node: node, seen: map[string]bool{}} }

func (w *writer) help(name, typ, text string) {
	if w.seen[name] {
		return
	}
	w.seen[name] = true
	fmt.Fprintf(&w.b, "# HELP %s %s\n# TYPE %s %s\n", name, text, name, typ)
}

func (w *writer) add(name string, l labels, v float64) {
	w.b.WriteString(name)
	w.b.WriteString(`{node="`)
	w.b.WriteString(escape(w.node))
	w.b.WriteByte('"')
	for i := 0; i+1 < len(l); i += 2 {
		fmt.Fprintf(&w.b, `,%s="%s"`, l[i], escape(l[i+1]))
	}
	w.b.WriteString("} ")
	w.b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
	w.b.WriteByte('\n')
}

func (w *writer) String() string { return w.b.String() }

func escape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", `\n`)
}
