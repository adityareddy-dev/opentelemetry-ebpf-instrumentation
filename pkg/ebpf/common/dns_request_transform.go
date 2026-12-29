// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"net"
	"strings"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/common/dnsparser"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

type dnsEventKey struct {
	dnsparser.DNSId
	conn  BpfConnectionInfoT
	name  string
	qtype dnsmessage.Type
	class dnsmessage.Class
}

func dnsEventExpireHandler(emitSpans func([]request.Span)) func(key dnsEventKey, span *request.Span) {
	return func(_ dnsEventKey, span *request.Span) {
		// final status is -1, which means we never received a response
		if span.Status == -1 && emitSpans != nil {
			span.Status = int(dnsparser.RCodeRefused)
			emitSpans([]request.Span{*span})
		}
	}
}

func unpackDNSEvent(event *DNSInfo) (dnsmessage.Message, error) {
	var msg dnsmessage.Message
	if event.GoResolver == 0 || event.Len <= uint32(len(event.Buf)) {
		err := msg.Unpack(event.Buf[:min(int(event.Len), len(event.Buf))])
		return msg, err
	}

	// A Go resolver read can exceed the ring buffer sample. Require the
	// full question for pairing, then keep each complete answer even if
	// the capture ends inside another record or before the EDNS padding.
	var parser dnsmessage.Parser
	header, err := parser.Start(event.Buf[:])
	if err != nil {
		return msg, err
	}
	msg.Header = header
	msg.Questions, err = parser.AllQuestions()
	if err != nil {
		return msg, err
	}
	for {
		answer, err := parser.Answer()
		if err != nil {
			return msg, nil
		}
		// dnsmessage ignores RDLENGTH for A/AAAA, so a corrupt record would
		// otherwise read into the zero-padded capture buffer.
		if (answer.Header.Type == dnsmessage.TypeA && answer.Header.Length != 4) ||
			(answer.Header.Type == dnsmessage.TypeAAAA && answer.Header.Length != 16) {
			return msg, nil
		}
		msg.Answers = append(msg.Answers, answer)
	}
}

func readDNSEventIntoSpan(parseCtx *EBPFParseContext, record *ringbuf.Record) (request.Span, bool, error) {
	event, err := ReinterpretCast[DNSInfo](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}

	msg, err := unpackDNSEvent(event)
	if err != nil {
		return request.Span{}, true, err
	}

	peer := ""
	hostname := ""
	hostPort := 0
	if event.Conn.S_port != 0 || event.Conn.D_port != 0 {
		peer, hostname = (*BPFConnInfo)(unsafe.Pointer(&event.Conn)).reqHostInfo()
		hostPort = int(event.Conn.D_port)
	}

	key := dnsEventKey{DNSId: dnsparser.DNSId{HostPID: event.Pid.HostPid, ID: event.Id}}

	curName := ""
	if len(msg.Questions) > 0 {
		curName = msg.Questions[0].Name.String()
	}

	var span *request.Span
	if event.GoResolver != 0 {
		// Go reuses the ID and question on TCP fallback. Each write
		// starts a new exchange, even if TCP picks the same local port.
		if len(msg.Questions) != 1 {
			return request.Span{}, true, nil
		}
		key.conn = event.Conn
		key.name = strings.ToLower(curName)
		key.qtype = msg.Questions[0].Type
		key.class = msg.Questions[0].Class
		if msg.Response {
			span, _ = parseCtx.dnsEvents.Get(key)
			if span == nil || span.Status != -1 {
				return request.Span{}, true, nil // unmatched or duplicate reply
			}
		}
	} else {
		// Unconnected events can share (HostPID, 0). A different
		// question is a collision, not a retransmission.
		span, _ = parseCtx.dnsEvents.Get(key)
		if span != nil && span.Path != "" && curName != "" && span.Path != curName {
			span = nil
		}
	}

	if span == nil {
		span = &request.Span{
			Type:              request.EventTypeDNS,
			Method:            "",
			Statement:         "",
			Path:              "",
			Peer:              peer,
			PeerPort:          int(event.Conn.S_port),
			Host:              hostname,
			HostPort:          hostPort,
			ContentLength:     0,
			RequestStart:      int64(event.Tp.Ts),
			Start:             int64(event.Tp.Ts),
			End:               int64(event.Tp.Ts + 1),
			TraceID:           trace.TraceID(event.Tp.TraceId),
			SpanID:            trace.SpanID(event.Tp.SpanId),
			ParentSpanID:      trace.SpanID(event.Tp.ParentId),
			ParentConditional: event.ParentStatus == parentStatusConditional,
			TraceFlags:        event.Tp.Flags,
			Status:            int(-1),
			Pid: request.PidInfo{
				HostPID:   app.PID(event.Pid.HostPid),
				UserPID:   app.PID(event.Pid.UserPid),
				Namespace: event.Pid.Ns,
			},
		}
	}

	if len(msg.Questions) > 0 {
		span.Method = dnsparser.Type(msg.Questions[0].Type).String()
		span.Path = curName
	}

	var addresses []string

	for _, answer := range msg.Answers {
		var str string
		switch answer.Header.Type {
		case dnsmessage.TypeA:
			ipv4 := answer.Body.(*dnsmessage.AResource)
			str = net.IP(ipv4.A[:]).String()
		case dnsmessage.TypeAAAA:
			ipv6 := answer.Body.(*dnsmessage.AAAAResource)
			str = net.IP(ipv6.AAAA[:]).String()
		}
		if str != "" {
			addresses = append(addresses, str)
		}
	}

	if span.Status == int(dnsparser.RCodeSuccess) && len(span.Statement) > 0 {
		return *span, true, nil // ignore duplicate
	}

	if len(addresses) > 0 {
		if span.Statement != "" {
			addresses = append(addresses, span.Statement)
		}
		span.Statement = strings.Join(addresses, ",")
	}

	parseCtx.dnsEvents.Add(key, span)

	var responseCode uint16

	prevStatus := span.Status

	if msg.Response {
		responseCode = uint16(msg.RCode)
		span.Status = int(responseCode)
		span.End = int64(event.Tp.Ts)
	} else {
		return *span, true, nil // ignore until we get a response or never hear back
	}

	if prevStatus == span.Status && span.Status != int(dnsparser.RCodeSuccess) {
		return *span, true, nil // ignore duplicate errors
	}

	return *span, false, nil
}
