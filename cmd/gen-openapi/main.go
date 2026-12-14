// Command gen-openapi writes the console API's OpenAPI document,
// api/openapi.yaml, from the operations the handlers register. Run it via
// `make api`, which also regenerates the clients from the document.
package main

import (
	"flag"
	"log"
	"os"

	"github.com/gabriel-vasile/ownscale/api"
)

func main() {
	out := flag.String("o", "api/openapi.yaml", "where to write the document")
	flag.Parse()

	spec, err := api.Spec()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, spec, 0o644); err != nil {
		log.Fatal(err)
	}
}
