package ui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Renderer holds parsed HTML templates and static file handlers embedded in the binary.
type Renderer struct {
	authorizeTmpl *template.Template
	consoleTmpl   *template.Template
	callbackTmpl  *template.Template
	staticHandler http.Handler
}

func NewRenderer() (*Renderer, error) {
	authTmpl, err := template.ParseFS(assets, "templates/authorize.html")
	if err != nil {
		return nil, err
	}
	consoleTmpl, err := template.ParseFS(assets, "templates/console.html")
	if err != nil {
		return nil, err
	}
	cbTmpl, err := template.ParseFS(assets, "templates/callback.html")
	if err != nil {
		return nil, err
	}
	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, err
	}
	return &Renderer{
		authorizeTmpl: authTmpl,
		consoleTmpl:   consoleTmpl,
		callbackTmpl:  cbTmpl,
		staticHandler: http.StripPrefix("/ui/static/", http.FileServer(http.FS(staticFS))),
	}, nil
}

func (r *Renderer) RenderAuthorize(w http.ResponseWriter, data any) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return r.authorizeTmpl.Execute(w, data)
}

func (r *Renderer) RenderConsole(w http.ResponseWriter, data any) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return r.consoleTmpl.Execute(w, data)
}

func (r *Renderer) RenderCallback(w http.ResponseWriter, data any) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return r.callbackTmpl.Execute(w, data)
}

func (r *Renderer) StaticHandler() http.Handler {
	return r.staticHandler
}
