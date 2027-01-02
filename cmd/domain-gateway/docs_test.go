package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tailscale/hujson"
)

// These tests keep the config examples in the README and docs/ loading with
// the current code, so a renamed or moved key fails CI instead of a reader.

var fencedJSONC = regexp.MustCompile("(?s)```jsonc\n(.*?)\n```")

// commentedKey matches a commented-out example key: `  // "key": value`.
var commentedKey = regexp.MustCompile(`(?m)^(\s*)// ("[a-z_]+":.*)$`)

func standardize(t *testing.T, where string, block []byte) []byte {
	t.Helper()
	standard, err := hujson.Standardize(block)
	if err != nil {
		t.Fatalf("%s: not valid JSONC: %v\n%s", where, err, block)
	}
	return standard
}

// strictKeys decodes a daemon config, rejecting keys the code does not know.
// Docs must use current keys; legacy allows the older top-level DNS keys.
func strictKeys(t *testing.T, where string, standard []byte, legacy ...bool) map[string]json.RawMessage {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(standard))
	decoder.DisallowUnknownFields()
	var err error
	if len(legacy) > 0 && legacy[0] {
		var c struct {
			config
			Listen          string `json:"dns_listen"`
			Database        string `json:"database"`
			AllocationLease string `json:"allocation_lease"`
		}
		err = decoder.Decode(&c)
	} else {
		var c config
		err = decoder.Decode(&c)
	}
	if err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(standard, &fields); err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	return fields
}

// loads runs a daemon config through parseCommand for role.
func loads(t *testing.T, where, role string, fields map[string]json.RawMessage, args ...string) {
	t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand(append([]string{role, "-config", path}, args...)); err != nil {
		t.Fatalf("%s as %s: %v", where, role, err)
	}
}

func without(fields map[string]json.RawMessage, keys ...string) map[string]json.RawMessage {
	copied := map[string]json.RawMessage{}
	for key, value := range fields {
		copied[key] = value
	}
	for _, key := range keys {
		delete(copied, key)
	}
	return copied
}

func TestReadmeDaemonConfigLoads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	heading := strings.Index(string(b), "### Daemon\n")
	if heading < 0 {
		t.Fatal("README daemon section not found")
	}
	const start = "```jsonc\n"
	at := strings.Index(string(b)[heading:], start)
	if at < 0 {
		t.Fatal("README daemon block not found")
	}
	block, _, ok := strings.Cut(string(b)[heading+at+len(start):], "\n```")
	if !ok {
		t.Fatal("README daemon block is not terminated")
	}
	fields := strictKeys(t, "README daemon block", standardize(t, "README daemon block", []byte(block)))
	// Keys shown commented out must exist too.
	uncommented := commentedKey.ReplaceAllString(block, "$1$2")
	strictKeys(t, "README daemon block, commented keys", standardize(t, "README daemon block, commented keys", []byte(uncommented)))
	// The README shows both roles' sections in one block; each role gets its
	// own file in practice.
	loads(t, "README daemon block", "dns", without(fields, "egress"))
	loads(t, "README daemon block", "egress", without(fields, "dns"))
}

// TestDocsConfigExamplesLoad checks every daemon config example (a JSONC
// block with a "tsnet" section) in docs/.
func TestDocsConfigExamplesLoad(t *testing.T) {
	docs, err := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range docs {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		for i, match := range fencedJSONC.FindAllSubmatch(b, -1) {
			if !bytes.Contains(match[1], []byte(`"tsnet"`)) {
				continue
			}
			where := filepath.Base(doc) + " example " + string(rune('1'+i))
			fields := strictKeys(t, where, standardize(t, where, match[1]))
			role := "dns"
			if _, ok := fields["egress"]; ok {
				role = "egress"
			}
			loads(t, where, role, fields)
		}
	}
}

func TestE2EConfigsLoad(t *testing.T) {
	for file, role := range map[string]string{"compose-dns.json": "dns", "compose-gateway.json": "egress"} {
		path := filepath.Join("..", "..", "e2e2", file)
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		fields := strictKeys(t, file, standardize(t, file, b), true)
		loads(t, file, role, fields)
	}
}
