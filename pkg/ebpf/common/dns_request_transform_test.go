// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/common/dnsparser"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

const testDNSPid = uint32(1234)

func newDNSParseContext() *EBPFParseContext {
	return &EBPFParseContext{
		dnsEvents: expirable.NewLRU[dnsEventKey, *request.Span](1024, nil, time.Minute),
	}
}

func dnsQueryRecord(t *testing.T, id uint16, name string) *ringbuf.Record {
	t.Helper()
	return dnsRecord(t, id, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id},
		Questions: []dnsmessage.Question{dnsQuestion(t, name)},
	})
}

func dnsAnswerRecord(t *testing.T, id uint16, name string, addr [4]byte) *ringbuf.Record {
	t.Helper()
	qname := dnsQuestion(t, name).Name
	return dnsRecord(t, id, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{dnsQuestion(t, name)},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: addr},
		}},
	})
}

func dnsQuestion(t *testing.T, name string) dnsmessage.Question {
	t.Helper()
	qname, err := dnsmessage.NewName(name)
	require.NoError(t, err)
	return dnsmessage.Question{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
}

func dnsRecord(t *testing.T, id uint16, msg dnsmessage.Message) *ringbuf.Record {
	t.Helper()

	packed, err := msg.Pack()
	require.NoError(t, err)

	event := BpfDnsReqT{Id: id}
	event.Pid.HostPid = testDNSPid
	event.Len = uint32(len(packed))
	copy(event.Buf[:], packed)

	raw := unsafe.Slice((*byte)(unsafe.Pointer(&event)), int(unsafe.Sizeof(event)))
	return &ringbuf.Record{RawSample: append([]byte(nil), raw...)}
}

func TestReadDNSEventIntoSpan_TraceFlags(t *testing.T) {
	record := dnsQueryRecord(t, 1, "example.com.")
	event, err := ReinterpretCast[DNSInfo](record.RawSample)
	require.NoError(t, err)
	event.Tp.Flags = TPFlagSampled

	span, _, err := readDNSEventIntoSpan(newDNSParseContext(), record)

	require.NoError(t, err)
	assert.Equal(t, uint8(TPFlagSampled), span.TraceFlags)
}

// Ensure a stale (HostPID, 0) occupant with a different question name does not
// suppress this answer
func TestReadDNSEventIntoSpan_ZeroIDCollisionDoesNotSuppressAnswer(t *testing.T) {
	parseCtx := newDNSParseContext()

	_, _, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 0, "a.example.com."))
	require.NoError(t, err)

	_, _, err = readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)

	// a concurrent transaction for a different name, same key
	span, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "b.example.com.", [4]byte{10, 0, 0, 2}))
	require.NoError(t, err)

	assert.False(t, ignore, "answer for a different name must not be treated as a duplicate")
	assert.Equal(t, "b.example.com.", span.Path)
	assert.Equal(t, "10.0.0.2", span.Statement)
	assert.Equal(t, int(dnsparser.RCodeSuccess), span.Status)
}

func TestReadDNSEventIntoSpan_DuplicateSameNameAnswerIgnored(t *testing.T) {
	parseCtx := newDNSParseContext()

	_, _, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 42, "a.example.com."))
	require.NoError(t, err)

	span, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 42, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)
	require.False(t, ignore)
	require.Equal(t, "10.0.0.1", span.Statement)

	dup, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 42, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)

	assert.True(t, ignore, "a retransmitted answer for the same name is a duplicate")
	assert.Equal(t, "10.0.0.1", dup.Statement, "duplicate must not append addresses again")
}

// Concurrent A and AAAA lookups share a question name, so the name-based
// collision guard cannot separate them. They stay distinct only while the eBPF
// layer reports the real transaction id.
func TestReadDNSEventIntoSpan_SameNameDistinctIDsStayDistinct(t *testing.T) {
	parseCtx := newDNSParseContext()

	_, _, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 1, "a.example.com."))
	require.NoError(t, err)
	_, _, err = readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 2, "a.example.com."))
	require.NoError(t, err)

	first, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 1, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)
	require.False(t, ignore)
	assert.Equal(t, "10.0.0.1", first.Statement)

	second, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 2, "a.example.com.", [4]byte{10, 0, 0, 2}))
	require.NoError(t, err)

	assert.False(t, ignore, "a second transaction for the same name must not be a duplicate")
	assert.Equal(t, "10.0.0.2", second.Statement)
}

// Documents the collision the eBPF id extraction removes: with every id at 0 the
// two transactions share a key, and the name guard cannot tell them apart
// because the name matches, so the second answer is dropped.
func TestReadDNSEventIntoSpan_SameNameZeroIDsCollide(t *testing.T) {
	parseCtx := newDNSParseContext()

	_, _, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 0, "a.example.com."))
	require.NoError(t, err)

	_, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)
	require.False(t, ignore)

	_, ignore, err = readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "a.example.com.", [4]byte{10, 0, 0, 2}))
	require.NoError(t, err)

	assert.True(t, ignore, "the second same-name transaction is lost when both ids are 0")
}

// A colliding key whose occupant holds a different name is a collision rather
// than a retransmit, so the incoming transaction starts a fresh span.
func TestReadDNSEventIntoSpan_ZeroIDCollisionAcrossNames(t *testing.T) {
	parseCtx := newDNSParseContext()

	_, _, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 0, "a.example.com."))
	require.NoError(t, err)
	_, _, err = readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)

	_, _, err = readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 0, "b.example.com."))
	require.NoError(t, err)

	span, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 0, "b.example.com.", [4]byte{10, 0, 0, 2}))
	require.NoError(t, err)

	assert.False(t, ignore, "an answer for a different name must not be a duplicate")
	assert.Equal(t, "b.example.com.", span.Path)
	assert.Equal(t, "10.0.0.2", span.Statement)
}

func TestReadDNSEventIntoSpan_QueryThenAnswerPairs(t *testing.T) {
	parseCtx := newDNSParseContext()

	query, ignore, err := readDNSEventIntoSpan(parseCtx, dnsQueryRecord(t, 7, "a.example.com."))
	require.NoError(t, err)
	assert.True(t, ignore, "a query without a response is not emitted")
	assert.Equal(t, -1, query.Status)
	assert.Equal(t, "A", query.Method)
	assert.Equal(t, "a.example.com.", query.Path)

	answer, ignore, err := readDNSEventIntoSpan(parseCtx, dnsAnswerRecord(t, 7, "a.example.com.", [4]byte{10, 0, 0, 1}))
	require.NoError(t, err)
	assert.False(t, ignore)
	assert.Equal(t, int(dnsparser.RCodeSuccess), answer.Status)
	assert.Equal(t, "10.0.0.1", answer.Statement)
	assert.Equal(t, request.EventTypeDNS, answer.Type)
}

func TestGoResolverPairing(t *testing.T) {
	ctx := newDNSParseContext()
	const name = "fallback.test."
	observe := func(record *ringbuf.Record, port uint16, ts uint64, ignored bool) request.Span {
		t.Helper()
		event, err := ReinterpretCast[DNSInfo](record.RawSample)
		require.NoError(t, err)
		event.GoResolver = 1
		event.Conn.S_port = port
		event.Conn.D_port = 53
		event.Tp.Ts = ts
		span, ignore, err := readDNSEventIntoSpan(ctx, record)
		require.NoError(t, err)
		require.Equal(t, ignored, ignore)
		return span
	}

	observe(dnsQueryRecord(t, 42, name), 40001, 10, true)
	answer := dnsAnswerRecord(t, 42, name, [4]byte{192, 0, 2, 1})
	observe(answer, 40002, 11, true)
	observe(dnsAnswerRecord(t, 43, name, [4]byte{}), 40001, 12, true)
	observe(dnsAnswerRecord(t, 42, "other.test.", [4]byte{}), 40001, 13, true)
	for _, q := range []dnsmessage.Question{
		{Name: dnsQuestion(t, name).Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
		{Name: dnsQuestion(t, name).Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassCHAOS},
	} {
		observe(dnsRecord(t, 42, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 42, Response: true},
			Questions: []dnsmessage.Question{q},
		}), 40001, 14, true)
	}

	truncated := dnsRecord(t, 42, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, Response: true, Truncated: true},
		Questions: []dnsmessage.Question{dnsQuestion(t, name)},
	})
	udp := observe(truncated, 40001, 20, false)
	require.Equal(t, int64(10), udp.Start)
	observe(truncated, 40001, 21, true)

	// UDP and TCP can be assigned the same ephemeral port.
	observe(dnsQueryRecord(t, 42, name), 40001, 30, true)
	tcp := observe(answer, 40001, 40, false)
	require.Equal(t, int64(30), tcp.Start)
	require.Equal(t, "192.0.2.1", tcp.Statement)
	observe(answer, 40001, 41, true)
}

func TestGoResolverClippedResponse(t *testing.T) {
	const name = "large.test."
	q := dnsQuestion(t, name)
	answer := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
	}
	for _, tc := range []struct {
		name  string
		count int
		want  string
	}{
		{"padding", 1, "192.0.2.1"},
		// The question uses 28 bytes including the header. Each compressed A record uses 16.
		{"answers", 33, strings.TrimSuffix(strings.Repeat("192.0.2.1,", 30), ",")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newDNSParseContext()
			query := dnsQueryRecord(t, 42, name)
			event, err := ReinterpretCast[DNSInfo](query.RawSample)
			require.NoError(t, err)
			event.GoResolver = 1
			event.Tp.Ts = 100
			_, ignore, err := readDNSEventIntoSpan(ctx, query)
			require.NoError(t, err)
			require.True(t, ignore)

			msg := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: 42, Response: true},
				Questions: []dnsmessage.Question{q},
			}
			for range tc.count {
				msg.Answers = append(msg.Answers, answer)
			}
			if tc.count == 1 {
				msg.Additionals = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232},
					Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, 600)}}},
				}}
			}
			reply := dnsRecord(t, 42, msg)
			event, err = ReinterpretCast[DNSInfo](reply.RawSample)
			require.NoError(t, err)
			event.GoResolver = 1
			event.Tp.Ts = 200
			require.Greater(t, int(event.Len), len(event.Buf))
			// A malformed message that fits in full must still fail.
			wireLen := event.Len
			event.Len = uint32(len(event.Buf))
			_, _, err = readDNSEventIntoSpan(ctx, reply)
			require.Error(t, err)
			event.Len = wireLen
			span, ignore, err := readDNSEventIntoSpan(ctx, reply)
			require.NoError(t, err)
			require.False(t, ignore)
			require.Equal(t, int64(100), span.Start)
			require.Equal(t, int64(200), span.End)
			require.Equal(t, int(dnsmessage.RCodeSuccess), span.Status)
			require.Equal(t, tc.want, span.Statement)
			_, ignore, err = readDNSEventIntoSpan(ctx, reply)
			require.NoError(t, err)
			require.True(t, ignore)
		})
	}
}

func TestGoResolverClippedRejectsCorruptRDLength(t *testing.T) {
	const name = "edge.test."
	q := dnsQuestion(t, name)
	hdrMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 130, Response: true},
		Questions: []dnsmessage.Question{q},
	}
	base, err := hdrMsg.Pack()
	require.NoError(t, err)

	cases := []struct {
		name     string
		answers  uint16
		trailing []byte
		want     string
	}{
		{
			name:     "a_rdlength_3",
			answers:  1,
			trailing: []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 3, 192, 0, 2},
			want:     "",
		},
		{
			name:     "a_rdlength_5",
			answers:  1,
			trailing: []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 5, 192, 0, 2, 1, 9},
			want:     "",
		},
		{
			name:    "valid_a_then_corrupt_a",
			answers: 2,
			trailing: []byte{
				0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 1,
				0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 3, 192, 0, 2,
			},
			want: "192.0.2.1",
		},
		{
			name:    "aaaa_rdlength_15",
			answers: 1,
			trailing: []byte{
				0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 10, 0, 15,
				0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			},
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newDNSParseContext()
			query := dnsQueryRecord(t, 130, name)
			event, err := ReinterpretCast[DNSInfo](query.RawSample)
			require.NoError(t, err)
			event.GoResolver = 1
			event.Conn.S_port = 40001
			event.Conn.D_port = 53
			event.Tp.Ts = 100
			_, ignore, err := readDNSEventIntoSpan(ctx, query)
			require.NoError(t, err)
			require.True(t, ignore)

			msg := append([]byte(nil), base...)
			binary.BigEndian.PutUint16(msg[6:8], tc.answers)
			msg = append(msg, tc.trailing...)
			var ev BpfDnsReqT
			ev.GoResolver = 1
			ev.Len = 659
			ev.Pid.HostPid = testDNSPid
			ev.Conn.S_port = 40001
			ev.Conn.D_port = 53
			ev.Tp.Ts = 210
			ev.Id = 130
			copy(ev.Buf[:], msg)
			raw := unsafe.Slice((*byte)(unsafe.Pointer(&ev)), int(unsafe.Sizeof(ev)))
			rec := &ringbuf.Record{RawSample: append([]byte(nil), raw...)}

			span, ignore, err := readDNSEventIntoSpan(ctx, rec)
			require.NoError(t, err)
			require.False(t, ignore)
			assert.Equal(t, int64(100), span.Start)
			assert.Equal(t, int64(210), span.End)
			assert.Equal(t, int(dnsmessage.RCodeSuccess), span.Status)
			assert.Equal(t, tc.want, span.Statement)
		})
	}
}
