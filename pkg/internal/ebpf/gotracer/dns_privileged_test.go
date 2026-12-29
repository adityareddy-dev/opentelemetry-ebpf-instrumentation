// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package gotracer

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
)

func TestGoResolverDNS(t *testing.T) {
	require.Equal(t, 0, os.Geteuid())
	require.NoError(t, rlimit.RemoveMemlock())

	dns, err := net.ListenPacket("udp4", "127.0.0.2:53")
	require.NoError(t, err)
	defer dns.Close()
	tcp, err := net.Listen("tcp4", dns.LocalAddr().String())
	require.NoError(t, err)
	defer tcp.Close()

	bin := filepath.Join(t.TempDir(), "dnsclient")
	out, err := exec.Command("go", "build", "-o", bin, "testdata/dnsclient/main.go").CombinedOutput()
	require.NoErrorf(t, err, "go build: %s", out)
	cmd := exec.CommandContext(t.Context(), bin, dns.LocalAddr().String())
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	url := waitForClientLine(t, collectClientLines(t, "resolver", stdout), "http://", 15*time.Second)
	stop, queue := attachGoTracer(t, app.PID(cmd.Process.Pid), config.ContextPropagationDisabled)
	defer stop()
	batches := queue.Subscribe()

	const delay = 20 * time.Millisecond
	const splitDelay = 15 * time.Millisecond
	type dnsCase struct {
		name         string
		forceTCP     bool
		udpTruncated bool
		udpPartial   bool
		nxdomain     bool
		tcpPadBytes  int
		tcpMultiA    bool
		tcpSplits    []int // framed (2+len) byte chunk sizes written before the remainder
		expectMinLen int
	}
	cases := []dnsCase{
		{name: "ok.test."},
		{name: "missing.test.", nxdomain: true},
		{name: "empty.test.", udpTruncated: true},
		{name: "partial.test.", udpTruncated: true, udpPartial: true},
		{name: "large.test.", udpTruncated: true, udpPartial: true, tcpPadBytes: 600, expectMinLen: 659},
		{name: "multi.test.", udpTruncated: true, tcpMultiA: true, expectMinLen: 556},
		{name: "split-single.test.", forceTCP: true, tcpSplits: []int{2, 30}},
		{name: "split-prefix.test.", forceTCP: true, tcpPadBytes: 600, tcpSplits: []int{1, 1, 200}},
		{name: "split-large.test.", forceTCP: true, tcpPadBytes: 600, tcpSplits: []int{2, 200}},
		{name: "split-multi.test.", forceTCP: true, tcpMultiA: true, tcpSplits: []int{2, 200}},
		{name: "fb-split.test.", udpTruncated: true, udpPartial: true, tcpPadBytes: 600, tcpSplits: []int{2, 200}},
		{name: "split-over-mss.test.", forceTCP: true, tcpPadBytes: 1950, tcpSplits: []int{2, 1460}},
	}
	ports := make(map[string][]int)
	client := http.Client{Timeout: 5 * time.Second}
	for _, tc := range cases {
		// Serve each exchange in resolver order and record its actual client port.
		reqURL := url + "/" + tc.name
		if tc.forceTCP {
			reqURL += "?tcp=1"
		}
		done := make(chan error, 1)
		var resp *http.Response
		go func() {
			var err error
			resp, err = client.Get(reqURL)
			done <- err
		}()

		var msg dnsmessage.Message
		var answer dnsmessage.Resource
		if !tc.forceTCP {
			buf := make([]byte, 1024)
			require.NoError(t, dns.SetReadDeadline(time.Now().Add(client.Timeout)))
			n, addr, err := dns.ReadFrom(buf)
			require.NoError(t, err)
			ports[tc.name] = append(ports[tc.name], addr.(*net.UDPAddr).Port)
			require.NoError(t, msg.Unpack(buf[:n]))
			require.Len(t, msg.Questions, 1)
			q := msg.Questions[0]
			require.Equal(t, tc.name, q.Name.String())
			msg.Response = true
			msg.RecursionAvailable = true
			answer = dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}
			switch {
			case tc.nxdomain:
				msg.RCode = dnsmessage.RCodeNameError
			case tc.udpTruncated && tc.udpPartial:
				msg.Truncated = true
				partial := answer
				partial.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}}
				msg.Answers = []dnsmessage.Resource{partial}
			case tc.udpTruncated:
				msg.Truncated = true
			default:
				msg.Answers = []dnsmessage.Resource{answer}
			}
			packet, err := msg.Pack()
			require.NoError(t, err)
			time.Sleep(delay)
			_, err = dns.WriteTo(packet, addr)
			require.NoError(t, err)
		}

		if tc.forceTCP || tc.udpTruncated {
			require.NoError(t, tcp.(*net.TCPListener).SetDeadline(time.Now().Add(client.Timeout)))
			conn, err := tcp.Accept()
			require.NoError(t, err)
			if tcConn, ok := conn.(*net.TCPConn); ok {
				require.NoError(t, tcConn.SetNoDelay(true))
			}
			ports[tc.name] = append(ports[tc.name], conn.RemoteAddr().(*net.TCPAddr).Port)
			require.NoError(t, conn.SetDeadline(time.Now().Add(client.Timeout)))
			var size uint16
			require.NoError(t, binary.Read(conn, binary.BigEndian, &size))
			query := make([]byte, size)
			_, err = io.ReadFull(conn, query)
			require.NoError(t, err)
			var retry dnsmessage.Message
			require.NoError(t, retry.Unpack(query))
			require.Len(t, retry.Questions, 1)
			q := retry.Questions[0]
			require.Equal(t, tc.name, q.Name.String())
			if !tc.forceTCP {
				require.Equal(t, msg.ID, retry.ID)
				require.Equal(t, msg.Questions, retry.Questions)
			}
			answer = dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}
			retry.Response = true
			retry.RecursionAvailable = true
			retry.Answers = []dnsmessage.Resource{answer}
			if tc.tcpPadBytes > 0 {
				retry.Additionals = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232},
					Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, tc.tcpPadBytes)}}},
				}}
			}
			if tc.tcpMultiA {
				retry.Additionals = nil
				for len(retry.Answers) < 33 {
					retry.Answers = append(retry.Answers, answer)
				}
			}
			packet, err := retry.Pack()
			require.NoError(t, err)
			if tc.expectMinLen > 0 {
				require.Len(t, packet, tc.expectMinLen)
			}
			framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
			time.Sleep(delay)
			pos := 0
			for _, sz := range tc.tcpSplits {
				_, err = conn.Write(framed[pos : pos+sz])
				require.NoError(t, err)
				pos += sz
				time.Sleep(splitDelay)
			}
			_, err = conn.Write(framed[pos:])
			conn.Close()
			require.NoError(t, err)
		}

		require.NoError(t, <-done)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		if tc.nxdomain {
			require.Equal(t, http.StatusBadGateway, resp.StatusCode)
			require.Contains(t, string(body), "no such host")
		} else {
			require.Equal(t, "192.0.2.1", string(body))
		}
	}

	servers := map[string]request.Span{}
	lookups := map[string][]request.Span{}
	// Wait past the DNS timeout to catch a late synthetic refusal.
	deadline := time.After(9 * time.Second)
	for {
		select {
		case batch := <-batches:
			for _, span := range batch {
				switch span.Type {
				case request.EventTypeHTTP:
					servers[span.Path] = span
				case request.EventTypeDNS:
					lookups[span.Path] = append(lookups[span.Path], span)
				}
			}
		case <-deadline:
			require.Len(t, servers, len(cases))
			require.Len(t, lookups, len(cases))
			for _, tc := range cases {
				parent, spans := servers["/"+tc.name], lookups[tc.name]
				require.Len(t, spans, len(ports[tc.name]), tc.name)
				assert.True(t, parent.SpanID.IsValid())
				for i, span := range spans {
					t.Logf("%s port=%d duration=%s status=%d answer=%s", tc.name, span.PeerPort, time.Duration(span.End-span.Start), span.Status, span.Statement)
					assert.True(t, span.SpanID.IsValid())
					assert.Equal(t, parent.TraceID, span.TraceID)
					assert.Equal(t, parent.SpanID, span.ParentSpanID)
					assert.Equal(t, ports[tc.name][i], span.PeerPort)
					assert.Equal(t, "A", span.Method)
					assert.GreaterOrEqual(t, time.Duration(span.End-span.Start), delay)
				}
				if len(spans) == 2 {
					assert.NotEqual(t, spans[0].SpanID, spans[1].SpanID)
					assert.Greater(t, spans[1].Start, spans[0].End)
				}
				if tc.nxdomain {
					assert.Equal(t, int(dnsmessage.RCodeNameError), spans[0].Status)
				} else {
					last := spans[len(spans)-1]
					assert.Equal(t, int(dnsmessage.RCodeSuccess), last.Status)
					if tc.tcpMultiA {
						assert.Contains(t, last.Statement, "192.0.2.1,")
					} else {
						assert.Equal(t, "192.0.2.1", last.Statement)
					}
				}
			}
			assert.Empty(t, lookups["empty.test."][0].Statement)
			assert.Equal(t, "192.0.2.8", lookups["partial.test."][0].Statement)
			assert.Equal(t, "192.0.2.8", lookups["fb-split.test."][0].Statement)
			return
		}
	}
}
