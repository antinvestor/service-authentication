// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tests

import (
	"net/http"
	"sync"

	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
)

// LoginStorageTransport keeps the login-storage session cookie the way a
// browser does. That cookie is Secure, and net/http's cookie jar never sends
// a Secure cookie to the plain-http test servers, so without this every
// request would start a new login session.
type LoginStorageTransport struct {
	Base http.RoundTripper

	mu      sync.Mutex
	session *http.Cookie
}

// NewLoginStorageTransport wraps http.DefaultTransport.
func NewLoginStorageTransport() *LoginStorageTransport {
	return &LoginStorageTransport{Base: http.DefaultTransport}
}

// Reset forgets the session, as a new browser would.
func (lt *LoginStorageTransport) Reset() {
	lt.mu.Lock()
	lt.session = nil
	lt.mu.Unlock()
}

// RoundTrip sends the held session cookie and keeps any new one.
func (lt *LoginStorageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	lt.mu.Lock()
	session := lt.session
	lt.mu.Unlock()
	if session != nil {
		req = req.Clone(req.Context())
		req.AddCookie(&http.Cookie{Name: session.Name, Value: session.Value})
	}
	base := lt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	for _, c := range resp.Cookies() {
		if c.Name == handlers.SessionKeySessionStorageName {
			lt.mu.Lock()
			lt.session = c
			lt.mu.Unlock()
		}
	}
	return resp, nil
}
