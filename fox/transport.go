package fox

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type transportKey struct {
	verifySSL bool
	proxyURL  string
	useEnv    bool
}

type transportPool struct {
	mu    sync.Mutex
	items map[transportKey]*http.Transport
}

func newTransportPool() *transportPool {
	return &transportPool{
		items: make(map[transportKey]*http.Transport),
	}
}

func (p *transportPool) get(verifySSL bool, proxyURL string, fresh bool) (*http.Transport, func(), error) {
	proxyURL = strings.TrimSpace(proxyURL)
	useEnv := proxyURL == "" && os.Getenv("FOX_USE_PROXY") == "1"

	build := func() (*http.Transport, error) {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConns = 64
		tr.MaxIdleConnsPerHost = 16
		tr.IdleConnTimeout = 90 * time.Second
		tr.ForceAttemptHTTP2 = true
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: !verifySSL}
		switch {
		case proxyURL != "":
			u, err := url.Parse(proxyURL)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return nil, newFoxErrf(ErrConfig, "", "invalid proxy URL %q", proxyURL)
			}
			tr.Proxy = http.ProxyURL(u)
		case useEnv:
			tr.Proxy = http.ProxyFromEnvironment
		default:
			tr.Proxy = nil
		}
		return tr, nil
	}

	if fresh {
		tr, err := build()
		if err != nil {
			return nil, nil, err
		}
		tr.DisableKeepAlives = true
		return tr, tr.CloseIdleConnections, nil
	}

	key := transportKey{verifySSL: verifySSL, proxyURL: proxyURL, useEnv: useEnv}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.items[key]; ok {
		return existing, func() {}, nil
	}
	tr, err := build()
	if err != nil {
		return nil, nil, err
	}
	p.items[key] = tr
	return tr, func() {}, nil
}

func (p *transportPool) closeIdle() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, tr := range p.items {
		tr.CloseIdleConnections()
	}
}
