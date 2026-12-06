package backend

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"
)

//go:embed templates/*.html
var templateFS embed.FS

type htmlPage struct {
	tmpl *template.Template
	csp  string
}

type htmlData struct {
	Message string
}

type htmlTemplates struct {
	success htmlPage
	error   htmlPage
}

func loadTemplates() (*htmlTemplates, error) {
	successPage, err := compileHTMLPage("templates/success.html")
	if err != nil {
		return nil, err
	}
	errorPage, err := compileHTMLPage("templates/error.html")
	if err != nil {
		return nil, err
	}
	return &htmlTemplates{
		success: successPage,
		error:   errorPage,
	}, nil
}

func compileHTMLPage(path string) (htmlPage, error) {
	raw, err := templateFS.ReadFile(path)
	if err != nil {
		return htmlPage{}, fmt.Errorf("read template %s: %w", path, err)
	}
	scriptBody, err := extractScriptBody(string(raw))
	if err != nil {
		return htmlPage{}, fmt.Errorf("extract script hash from %s: %w", path, err)
	}
	sum := sha256.Sum256([]byte(scriptBody))
	hashB64 := base64.StdEncoding.EncodeToString(sum[:])

	tmpl, err := template.New(path).Parse(string(raw))
	if err != nil {
		return htmlPage{}, fmt.Errorf("parse template %s: %w", path, err)
	}

	csp := fmt.Sprintf(
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		hashB64,
	)
	return htmlPage{tmpl: tmpl, csp: csp}, nil
}

func extractScriptBody(src string) (string, error) {
	const openTag = "<script>"
	const closeTag = "</script>"
	start := strings.Index(src, openTag)
	if start < 0 {
		return "", fmt.Errorf("missing %s", openTag)
	}
	rest := src[start+len(openTag):]
	end := strings.Index(rest, closeTag)
	if end < 0 {
		return "", fmt.Errorf("missing %s", closeTag)
	}
	return rest[:end], nil
}
