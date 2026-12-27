// Command fakeproviders stands in for the login providers that can't run in
// the dev stack. Anyone can sign in as anyone, so it must never be public.
package main

import (
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {})
	microsoft{issuer: os.Getenv("PUBLIC_URL") + "/microsoft"}.register(mux)
	new(google).register(mux)
	(&github{publicURL: os.Getenv("PUBLIC_URL"), consoleURL: os.Getenv("CONSOLE_URL")}).register(mux)
	log.Fatal(http.ListenAndServe(":8090", mux))
}

var chooserPage = template.Must(template.New("chooser").Parse(`<!doctype html>
<title>Fake {{.Provider}}</title>
<h1>Fake {{.Provider}}: choose an account</h1>
<ul>{{range .Choices}}<li><a href="{{.URL}}">{{.Label}}</a></li>{{end}}</ul>
`))

type choice struct{ Label, URL string }

// choose shows a link per account, which goes back to the app with the
// account as the authorization code.
func choose(w http.ResponseWriter, r *http.Request, provider string, accounts []string) {
	redirect, err := url.Parse(r.FormValue("redirect_uri"))
	if err != nil || redirect.Scheme != "https" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	var choices []choice
	for _, account := range accounts {
		u := *redirect
		u.RawQuery = url.Values{"code": {account}, "state": {r.FormValue("state")}}.Encode()
		choices = append(choices, choice{Label: account, URL: u.String()})
	}
	if err := chooserPage.Execute(w, map[string]any{"Provider": provider, "Choices": choices}); err != nil {
		log.Print(err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Print(err)
	}
}
