package main

import (
	"strings"
	"testing"
)

func TestSafeJoinRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	bad := []string{"..", "../secrets", `..\secrets`, "sub/../../escape", "a/b/../../../x"}
	for _, rel := range bad {
		if _, err := safeJoin(root, rel); err == nil {
			t.Fatalf("safeJoin(%q) = accepted, want traversal rejected", rel)
		}
	}
	got, err := safeJoin(root, "sub/page.html")
	if err != nil {
		t.Fatalf("safeJoin(sub/page.html): %v", err)
	}
	if !strings.HasSuffix(got, "page.html") {
		t.Fatalf("safeJoin returned %q, want a path under root", got)
	}
}

func TestExtractTitle(t *testing.T) {
	data := []byte("<html><head><TITLE>  Hello &amp; World </TITLE></head></html>")
	if got := extractTitle(data, "fallback"); got != "Hello & World" {
		t.Fatalf("extractTitle = %q, want %q", got, "Hello & World")
	}
	if got := extractTitle([]byte("<p>no title here</p>"), "fallback"); got != "fallback" {
		t.Fatalf("extractTitle without title = %q, want fallback", got)
	}
	if got := extractTitle([]byte("<title>   </title>"), "fallback"); got != "fallback" {
		t.Fatalf("extractTitle blank = %q, want fallback", got)
	}
}

func TestMakeSnippet(t *testing.T) {
	data := []byte("<p>The <b>tunnel</b> carries bytes for study, and this sentence adds context around the match so the snippet has length.</p>")
	sn := makeSnippet(data, "TUNNEL")
	if sn == "" {
		t.Fatal("makeSnippet found no match, want a snippet")
	}
	if !strings.Contains(sn, "carries") {
		t.Fatalf("snippet missing context: %q", sn)
	}
	if strings.Contains(sn, "<b>") {
		t.Fatalf("snippet still contains tags: %q", sn)
	}
	if !strings.Contains(sn, "<mark>") {
		t.Fatalf("snippet missing highlight: %q", sn)
	}
	if got := makeSnippet(data, "zebra"); got != "" {
		t.Fatalf("makeSnippet for absent query = %q, want empty", got)
	}
}

func TestListedAndSearchable(t *testing.T) {
	if !searchable(".html") || !searchable(".MD") {
		t.Fatal("html/md must be searchable")
	}
	if searchable(".pdf") {
		t.Fatal("pdf must be listed-only")
	}
	if !listed(".pdf") || !listed(".mp4") || listed(".exe") {
		t.Fatal("extension classification is wrong")
	}
}
