package storage

import (
	"net/http"

	"github.com/ai-builder/controller/internal/netpolicy"
)

type Network struct {
	public      *http.Client
	adminGlobal *http.Client
}

func NewNetwork(allowPrivate bool) Network {
	var n Network
	n.public = netpolicy.StorageHTTPClient(false)
	if allowPrivate {
		n.adminGlobal = netpolicy.StorageHTTPClient(true)
	}
	return n
}

func (n Network) Client(global bool) *http.Client {
	if global && n.adminGlobal != nil {
		return n.adminGlobal
	}
	return n.public
}
