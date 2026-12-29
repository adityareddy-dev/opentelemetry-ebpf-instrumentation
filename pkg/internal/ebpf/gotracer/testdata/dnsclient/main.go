// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// Serve a lookup over HTTP so the test can check the DNS span's parent.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
)

func main() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forceTCP := r.URL.Query().Get("tcp") == "1"
		resolver := net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if forceTCP {
					network = "tcp"
				}
				return (&net.Dialer{}).DialContext(ctx, network, os.Args[1])
			},
		}
		ips, err := resolver.LookupIP(r.Context(), "ip4", strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, ips[0])
	}))
	defer server.Close()
	fmt.Println(server.URL)
	_, _ = fmt.Scanln()
}
