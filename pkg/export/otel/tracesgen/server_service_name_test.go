// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func selectedTraceAttrs(t *testing.T, selection attributes.Selection) map[attr.Name]struct{} {
	t.Helper()
	selected, err := UserSelectedAttributes(&attributes.SelectorConfig{SelectionCfg: selection})
	require.NoError(t, err)
	return selected
}

func TestTraceAttributesSelector_ServerServiceNameOnClientSpans(t *testing.T) {
	everything := selectedTraceAttrs(t, attributes.Selection{"*": {Include: []string{"*"}}})

	for _, tc := range []struct {
		name    string
		event   request.EventType
		subType int
		want    bool
	}{
		{name: "http client", event: request.EventTypeHTTPClient, want: true},
		{name: "sql++ client", event: request.EventTypeHTTPClient, subType: request.HTTPSubtypeSQLPP, want: true},
		{name: "grpc client", event: request.EventTypeGRPCClient, want: true},
		{name: "sql client", event: request.EventTypeSQLClient, want: true},
		{name: "redis client", event: request.EventTypeRedisClient, want: true},
		{name: "kafka client", event: request.EventTypeKafkaClient, want: true},
		{name: "mqtt client", event: request.EventTypeMQTTClient, want: true},
		{name: "nats client", event: request.EventTypeNATSClient, want: true},
		{name: "amqp client", event: request.EventTypeAMQPClient, want: true},
		{name: "iso8583 client", event: request.EventTypeISO8583Client, want: true},
		{name: "sunrpc client", event: request.EventTypeSunRPCClient, want: true},
		{name: "mongo client", event: request.EventTypeMongoClient, want: true},
		{name: "couchbase client", event: request.EventTypeCouchbaseClient, want: true},
		{name: "aerospike client", event: request.EventTypeAerospikeClient, want: true},
		{name: "memcached client", event: request.EventTypeMemcachedClient, want: true},
		{name: "http server", event: request.EventTypeHTTP},
		{name: "grpc server", event: request.EventTypeGRPC},
		{name: "sql server", event: request.EventTypeSQLServer},
		{name: "redis server", event: request.EventTypeRedisServer},
		{name: "kafka server", event: request.EventTypeKafkaServer},
		{name: "mqtt server", event: request.EventTypeMQTTServer},
		{name: "nats server", event: request.EventTypeNATSServer},
		{name: "iso8583 server", event: request.EventTypeISO8583Server},
		{name: "sunrpc server", event: request.EventTypeSunRPCServer},
		{name: "aerospike server", event: request.EventTypeAerospikeServer},
		{name: "memcached server", event: request.EventTypeMemcachedServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := TraceAttributesSelector(&request.Span{
				Type:           tc.event,
				SubType:        tc.subType,
				Host:           "10.0.0.1",
				HostPort:       8080,
				HostName:       "payments",
				Peer:           "10.0.0.2",
				PeerName:       "checkout",
				OtherNamespace: "prod",
				Service:        svc.Attrs{UID: svc.UID{Name: "checkout", Namespace: "shop"}},
			}, everything)

			v, ok := attrValue(attrs, "server.service.name")
			assert.Equal(t, tc.want, ok)
			if ok {
				assert.Equal(t, "payments.prod", v.AsString())
			}

			_, ok = attrValue(attrs, "service.peer.name")
			assert.False(t, ok, "service.peer.name is deprecated")
		})
	}
}

func TestTraceAttributesSelector_ServerServiceNameSelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		selection attributes.Selection
		want      bool
	}{
		{name: "not selected"},
		{
			name:      "included",
			selection: attributes.Selection{"traces": {Include: []string{"server.service.name"}}},
			want:      true,
		},
		{
			name:      "included by a wildcard",
			selection: attributes.Selection{"*": {Include: []string{"*"}}},
			want:      true,
		},
		{
			name: "excluded from a wildcard",
			selection: attributes.Selection{
				"*":      {Include: []string{"*"}},
				"traces": {Exclude: []string{"server.service.name"}},
			},
		},
		{
			name:      "the old name selects nothing",
			selection: attributes.Selection{"traces": {Include: []string{"service.peer.name"}}},
		},
		{
			name: "the old name excludes nothing",
			selection: attributes.Selection{
				"*":      {Include: []string{"*"}},
				"traces": {Exclude: []string{"service.peer.name"}},
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := TraceAttributesSelector(&request.Span{
				Type:     request.EventTypeHTTPClient,
				Method:   "GET",
				Path:     "/pay",
				Host:     "10.0.0.1",
				HostPort: 8080,
				HostName: "payments",
				Status:   200,
			}, selectedTraceAttrs(t, tc.selection))

			_, ok := attrValue(attrs, "server.service.name")
			assert.Equal(t, tc.want, ok)
			_, ok = attrValue(attrs, "service.peer.name")
			assert.False(t, ok, "service.peer.name is deprecated")
		})
	}
}
