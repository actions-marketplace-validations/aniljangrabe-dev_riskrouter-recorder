// riskrouter-canonical prints a record's canonical form or digest (Apache-2.0).
//
//	riskrouter-canonical canonical record.json
//	riskrouter-canonical digest <salt_hex> record.json
//	riskrouter-canonical lines      (stdin: "<salt_hex> <record JSON>" per line; for the cross-language test)
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"riskrouter.eu/recorder/canonicalrecord"
)

func main() {
	args := os.Args[1:]
	switch {
	case len(args) == 2 && args[0] == "canonical":
		text, err := os.ReadFile(args[1])
		exitIf(err)
		c, err := canonicalrecord.Canonical(text)
		exitIf(err)
		fmt.Println(c)
	case len(args) == 3 && args[0] == "digest":
		text, err := os.ReadFile(args[2])
		exitIf(err)
		d, err := canonicalrecord.Digest(args[1], text)
		exitIf(err)
		fmt.Println(d)
	case len(args) == 1 && args[0] == "lines":
		in := bufio.NewScanner(os.Stdin)
		in.Buffer(make([]byte, 1<<20), 1<<24)
		for in.Scan() {
			salt, text, _ := strings.Cut(in.Text(), " ")
			d, err := canonicalrecord.Digest(salt, []byte(text))
			if err != nil {
				fmt.Println("refused " + err.Error())
				continue
			}
			c, _ := canonicalrecord.Canonical([]byte(text))
			fmt.Println("ok " + d + " " + hex.EncodeToString([]byte(c)))
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: riskrouter-canonical canonical <record.json> | digest <salt_hex> <record.json> | lines")
		os.Exit(2)
	}
}

func exitIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL  "+err.Error())
		os.Exit(1)
	}
}
