package api

import (
	"net/http"
)

type Registrar struct {
	Mux *http.ServeMux
}

func (r Registrar) HandleHTTP(pattern string, endpoint http.HandlerFunc) {
	r.Mux.HandleFunc(pattern, endpoint)
}

type Endpoint func(http.ResponseWriter, *http.Request, []byte)

func (r Registrar) Handle(pattern string, policy BodyPolicy, endpoint Endpoint) {
	r.Mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
		if policy.Limit == 0 {
			endpoint(w, req, nil)
			return
		}
		raw, err := ReadJSON(w, req, policy)
		if err != nil {
			WriteError(w, err)
			return
		}
		endpoint(w, req, raw)
	})
}
