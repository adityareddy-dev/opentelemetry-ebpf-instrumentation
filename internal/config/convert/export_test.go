// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	otelconfx "go.opentelemetry.io/contrib/otelconf/x"

	"go.opentelemetry.io/obi/internal/config/schema"
	glob "go.opentelemetry.io/obi/internal/third_party/legacyglob"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/debug"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/filter"
	"go.opentelemetry.io/obi/pkg/kube/kubecache"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"
)

func TestRuntimeToV2DefaultConfig(t *testing.T) {
	t.Parallel()

	doc, ext := RuntimeToV2(nil)

	require.Equal(t, "1.0", doc.FileFormat)
	require.NotNil(t, doc.LogLevel)
	require.Equal(t, otelconfx.SeverityNumberInfo, *doc.LogLevel)
	require.Same(t, ext, doc.Extensions.OBI)
	require.NotNil(t, doc.Resource)
	require.NotNil(t, doc.Propagator)
	require.NotNil(t, doc.TracerProvider)
	require.NotNil(t, doc.MeterProvider)
	require.Equal(t, schema.SupportedVersion, ext.Version)
	require.NotNil(t, ext.Capture.Rules)
	require.NotNil(t, ext.Capture.Telemetry)

	require.Empty(t, doc.Resource.Attributes)
	require.Equal(t, int((15 * time.Second).Milliseconds()), value(t, doc.TracerProvider, "processors", "0", "batch", "schedule_delay"))
	require.Equal(t, 16384, value(t, doc.TracerProvider, "processors", "0", "batch", "max_queue_size"))
	require.Equal(t, 4096, value(t, doc.TracerProvider, "processors", "0", "batch", "max_export_batch_size"))
	require.Empty(t, value(t, doc.TracerProvider, "processors", "0", "batch", "exporter", "otlp_grpc", "endpoint"))
	require.Equal(t, false, value(t, doc.TracerProvider, "processors", "0", "batch", "exporter", "otlp_grpc", "tls", "insecure"))
	require.Nil(t, doc.TracerProvider.Sampler)
	require.Equal(t, int(time.Minute.Milliseconds()), value(t, doc.MeterProvider, "readers", "0", "periodic", "interval"))
	require.Empty(t, value(t, doc.MeterProvider, "readers", "0", "periodic", "exporter", "otlp_grpc", "endpoint"))
	require.Equal(t, false, value(t, doc.MeterProvider, "readers", "0", "periodic", "exporter", "otlp_grpc", "tls", "insecure"))
	require.Equal(t, 0, value(t, doc.MeterProvider, "readers", "1", "pull", "exporter", "prometheus/development", "port"))

	require.Equal(t, schema.CaptureActionInclude, value(t, ext.Capture.Policy, "default_action"))
	require.Equal(t, schema.MatchOrderFirstMatchWins, value(t, ext.Capture.Policy, "match_order"))
	require.Equal(t, schema.Duration(0), value(t, ext.Capture.Policy, "poll_interval"))
	require.Equal(t, schema.Duration(5*time.Second), value(t, ext.Capture.Policy, "min_process_age"))

	require.Equal(t, 500, value(t, ext.Capture.Engine, "batching", "wakeup_len"))
	require.Equal(t, 4096, value(t, ext.Capture.Engine, "batching", "stats", "wakeup_bytes"))
	require.Equal(t, 100, value(t, ext.Capture.Engine, "batching", "batch_length"))
	require.Equal(t, schema.Duration(time.Second), value(t, ext.Capture.Engine, "batching", "batch_timeout"))
	require.Equal(t, config.TCBackendAuto, value(t, ext.Capture.Engine, "traffic", "control_backend"))
	require.Equal(t, config.MapReaderAuto, value(t, ext.Capture.Engine, "traffic", "force_map_reader"))
	require.Equal(t, 0, value(t, ext.Capture.Engine, "maps", "global_scale_factor"))
	require.Equal(t, "/sys/fs/bpf/", value(t, ext.Capture.Engine, "bpf_filesystem", "path"))

	require.Equal(t, 50, value(t, ext.Capture.Channels, "buffer_len"))
	require.Equal(t, schema.Duration(time.Minute), value(t, ext.Capture.Channels, "send_timeout"))
	require.Equal(t, false, value(t, ext.Capture.Safety, "enforce_system_capabilities"))
	require.Equal(t, 100, value(t, ext.Capture.Limits, "metric_span_names"))

	require.Equal(t, false, value(t, ext.Capture.Network, "capture", "enabled"))
	require.Equal(t, schema.NetworkSourceSocketFilter, value(t, ext.Capture.Network, "capture", "source"))
	require.Equal(t, []string{"lo"}, value(t, ext.Capture.Network, "capture", "selection", "interfaces", "exclude"))
	require.Equal(t, schema.NetworkDirectionBoth, value(t, ext.Capture.Network, "capture", "selection", "direction"))
	require.Equal(t, false, value(t, ext.Capture.Network, "stats", "enabled"))
	require.Empty(t, value(t, ext.Capture.Network, "stats", "features"))

	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "traces"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "metrics"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "body_size_metrics"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "dns", "enabled", "traces"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "dns", "enabled", "metrics"))
	require.ElementsMatch(t, []string{
		string(protocolHTTP),
		string(protocolGRPC),
		"db",
		string(protocolSQL),
		string(protocolRedis),
		string(protocolKafka),
		string(protocolMongo),
		string(protocolCouchbase),
		string(protocolDNS),
		string(protocolGPU),
		string(protocolAerospike),
		string(protocolISO8583),
	}, keys(ext.Capture.Instrumentation))

	require.Equal(t, true, value(t, ext.Capture.Runtimes, "go", "enabled"))
	require.Equal(t, true, value(t, ext.Capture.Runtimes, "nodejs", "enabled"))
	require.Equal(t, true, value(t, ext.Capture.Runtimes, "java", "enabled"))
	require.Equal(t, false, value(t, ext.Capture.Runtimes, "rust", "enabled"))

	require.Equal(t, 256, value(t, ext.Capture.Telemetry, "traces", "reporters_cache_len"))
	require.Equal(t, 256, value(t, ext.Capture.Telemetry, "metrics", "reporters_cache_len"))
	require.Equal(t, schema.Duration(5*time.Minute), value(t, ext.Capture.Telemetry, "metrics", "ttl"))

	require.Equal(t, schema.KubernetesModeAutodetect, value(t, ext.Enrich, "enrichers", "kubernetes", "mode"))
	require.Equal(t, schema.Duration(30*time.Second), value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "initial_sync_timeout"))
	require.Equal(t, schema.Duration(30*time.Minute), value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "resync_period"))
	require.Equal(t, []transform.Source{transform.SourceK8s, transform.SourceECS}, value(t, ext.Enrich, "service_name", "sources"))
	require.Equal(t, 1024, value(t, ext.Enrich, "service_name", "cache", "size"))
	require.Equal(t, schema.Duration(5*time.Minute), value(t, ext.Enrich, "service_name", "cache", "ttl"))
	require.Equal(t, "unresolved", value(t, ext.Enrich, "service_name", "unresolved_hosts", "names", "default"))

	require.Equal(t, false, value(t, ext.Correlation, "log_trace_annotation", "enabled"))
	require.Equal(t, schema.Duration(30*time.Minute), value(t, ext.Correlation, "log_trace_annotation", "cache", "ttl"))
	require.Equal(t, 128, value(t, ext.Correlation, "log_trace_annotation", "cache", "size"))
	require.Equal(t, 8, value(t, ext.Correlation, "log_trace_annotation", "async_writer", "workers"))
	require.Equal(t, "trace_id", value(t, ext.Correlation, "log_trace_annotation", "field_names", "trace_id"))
	require.Equal(t, "span_id", value(t, ext.Correlation, "log_trace_annotation", "field_names", "span_id"))
	require.Equal(t, true, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "enabled"))
	require.Equal(t, config.LogEnricherPlacementSuffix, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "placement"))
	require.Equal(t, config.LogEnricherMultilineFirstLine, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "multiline"))

	require.Equal(t, schema.LogFormatText, value(t, ext.Daemon, "logging", "format"))
	require.Equal(t, schema.ConfigFormatUnset, value(t, ext.Daemon, "logging", "config_format"))
	require.Equal(t, debug.TracePrinterDisabled, value(t, ext.Daemon, "logging", "debug_trace_output"))
	require.Equal(t, schema.Duration(10*time.Second), value(t, ext.Daemon, "shutdown", "timeout"))
	require.Equal(t, imetrics.InternalMetricsExporterDisabled, value(t, ext.Daemon, "internal_metrics", "exporter"))
	require.Equal(t, "/internal/metrics", value(t, ext.Daemon, "internal_metrics", "prometheus", "path"))
	require.Equal(t, false, value(t, ext.Daemon, "telemetry", "metrics", "prometheus", "allow_service_graph_self_references"))
	require.Equal(t, 10000, value(t, ext.Daemon, "telemetry", "metrics", "prometheus", "span_metrics_service_cache_size"))

	require.Len(t, ext.Capture.Rules, 3)
	require.Equal(t, "exclude-obi-and-collectors", ext.Capture.Rules[0].Name)
	require.Equal(t, "exclude-system-namespaces", ext.Capture.Rules[1].Name)
	require.Equal(t, "exclude-otlp-exporters", ext.Capture.Rules[2].Name)
	require.Equal(t, 4317, value(t, ext.Capture.Rules[2].Match, "process", "exports_otlp", "port"))
	require.Equal(t, "protobuf", value(t, ext.Capture.Rules[2].Match, "process", "exports_otlp", "protocol"))
}

func TestRuntimeToV2NilRoutesOnlyExportsDiscovery(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.Routes = nil

	_, ext := RuntimeToV2(&cfg)

	routes, ok := value(t, ext.Capture.Instrumentation, "http", "routes").(schema.HTTPRoutes)
	require.True(t, ok)
	require.Equal(t, schema.Duration(10*time.Second), routes.Discovery.Timeout)
	require.Nil(t, routes.Incoming)
	require.Nil(t, routes.Outgoing)
}

func TestRuntimeToV2CustomConfig(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.ChannelBufferLen = 77
	cfg.ChannelSendTimeout = 2 * time.Second
	cfg.ChannelSendTimeoutPanic = true
	cfg.EnforceSysCaps = true
	cfg.LogLevel = obi.LogLevelDebug
	cfg.LogFormat = obi.LogFormatJSON
	cfg.LogConfig = obi.LogConfigOptionYAML
	cfg.TracePrinter = debug.TracePrinterJSON
	cfg.ShutdownTimeout = 3 * time.Second
	cfg.ProfilePort = 6060
	cfg.InternalMetrics.Exporter = imetrics.InternalMetricsExporterPrometheus
	cfg.InternalMetrics.Prometheus.Port = 9090
	cfg.InternalMetrics.Prometheus.Path = "/debug/metrics"
	cfg.InternalMetrics.BpfMetricScrapeInterval = 4 * time.Second

	cfg.Attributes.InstanceID.OverrideHostname = "host-override"
	cfg.Attributes.HostID.Override = "host-id-1"
	cfg.Attributes.Kubernetes.Enable = "true"
	cfg.Attributes.Kubernetes.ClusterName = "cluster-a"
	cfg.Attributes.Kubernetes.KubeconfigPath = "/etc/kube/config"
	cfg.Attributes.Kubernetes.InformersSyncTimeout = 42 * time.Second
	cfg.Attributes.Kubernetes.ReconnectInitialInterval = 43 * time.Second
	cfg.Attributes.Kubernetes.InformersResyncPeriod = 44 * time.Second
	cfg.Attributes.Kubernetes.DropExternal = true
	cfg.Attributes.Kubernetes.DisableInformers = []string{"node", "service"}
	cfg.Attributes.Kubernetes.MetaCacheAddress = "kube-cache:8999"
	cfg.Attributes.Kubernetes.MetaCacheTLS = kubecache.ClientTLSConfig{CAFile: "/tls/ca.crt"}
	cfg.Attributes.Kubernetes.MetaRestrictLocalNode = true
	cfg.Attributes.Kubernetes.MetaSourceLabels.ServiceName = "app.kubernetes.io/name"
	cfg.Attributes.Kubernetes.MetaSourceLabels.ServiceNamespace = "app.kubernetes.io/part-of"
	cfg.Attributes.Kubernetes.ResourceLabels = map[string][]string{
		"service.name":    {"app"},
		"service.version": {"version"},
	}
	cfg.Attributes.Kubernetes.ServiceNameTemplate = "{{ .Meta.Name }}"
	cfg.Attributes.RenameUnresolvedHosts = "unknown"
	cfg.Attributes.RenameUnresolvedHostsOutgoing = "unknown-out"
	cfg.Attributes.RenameUnresolvedHostsIncoming = "unknown-in"
	cfg.Attributes.MetadataRetry.Timeout = 45 * time.Second
	cfg.Attributes.MetadataRetry.StartInterval = 46 * time.Millisecond
	cfg.Attributes.MetadataRetry.MaxInterval = 47 * time.Second
	cfg.Attributes.Select = attributes.Selection{
		"traces": attributes.InclusionLists{
			Include: []string{"http.route"},
		},
	}
	cfg.Attributes.ExtraGroupAttributes = obi.ExtraGroupAttributesMap{
		"k8s_app_meta": []attr.Name{attr.K8sPodName},
	}
	cfg.NameResolver.Sources = []transform.Source{transform.SourceDNS, transform.SourceK8s}
	cfg.NameResolver.CacheLen = 901
	cfg.NameResolver.CacheTTL = 902 * time.Second

	cfg.Discovery.PollInterval = 5 * time.Second
	cfg.Discovery.MinProcessAge = 6 * time.Second
	cfg.Discovery.BPFPidFilterOff = true
	cfg.Discovery.SkipGoSpecificTracers = true
	cfg.NodeJS.Enabled = false
	cfg.Java.Enabled = false
	cfg.Java.Debug = true
	cfg.Java.DebugInstrumentation = true
	cfg.Java.Timeout = 7 * time.Second
	cfg.Rust.Enabled = true

	cfg.EBPF.BpfDebug = true
	cfg.EBPF.ProtocolDebug = true
	cfg.EBPF.WakeupLen = 8
	cfg.EBPF.StatsWakeupDataBytes = 8192
	cfg.EBPF.BatchLength = 9
	cfg.EBPF.BatchTimeout = 10 * time.Second
	cfg.EBPF.ContextPropagation = config.ContextPropagationAll
	cfg.EBPF.OverrideBPFLoopEnabled = true
	cfg.EBPF.DisableBlackBoxCP = true
	cfg.EBPF.DisableGoChannelLinks = true
	cfg.EBPF.PopulateTraceContext = true
	cfg.EBPF.TCBackend = config.TCBackendTCX
	cfg.EBPF.HighRequestVolume = true
	cfg.EBPF.BPFFSPath = "/tmp/bpf"
	cfg.EBPF.CgroupFSPath = "/host/sys/fs/cgroup"
	cfg.EBPF.MaxTransactionTime = 11 * time.Second
	cfg.EBPF.TrackRequestHeaders = true
	cfg.EBPF.HTTPRequestTimeout = 12 * time.Second
	cfg.EBPF.BufferSizes.HTTP = 100
	cfg.EBPF.BufferSizes.MySQL = 101
	cfg.EBPF.BufferSizes.Postgres = 102
	cfg.EBPF.BufferSizes.MSSQL = 103
	cfg.EBPF.BufferSizes.Kafka = 104
	cfg.EBPF.BufferSizes.TCP = 105
	cfg.EBPF.BufferSizes.Aerospike = 106
	cfg.EBPF.HeuristicSQLDetect = true
	cfg.EBPF.SanitizeDBQueryText = true
	cfg.EBPF.MySQLPreparedStatementsCacheSize = 200
	cfg.EBPF.PostgresPreparedStatementsCacheSize = 201
	cfg.EBPF.MSSQLPreparedStatementsCacheSize = 202
	cfg.EBPF.RedisDBCache.Enabled = true
	cfg.EBPF.RedisDBCache.MaxSize = 203
	cfg.EBPF.KafkaTopicUUIDCacheSize = 204
	cfg.EBPF.MongoRequestsCacheSize = 205
	cfg.EBPF.CouchbaseDBCacheSize = 206
	cfg.EBPF.DNSRequestTimeout = 13 * time.Second
	cfg.EBPF.InstrumentCuda = config.CudaModeOn
	cfg.EBPF.LogEnricher.Services = []config.LogEnricherServiceConfig{
		{
			Service: services.GlobDefinitionCriteria{
				{Path: services.NewGlob("/srv/*")},
			},
		},
	}
	cfg.EBPF.LogEnricher.CacheTTL = 903 * time.Second
	cfg.EBPF.LogEnricher.CacheSize = 904
	cfg.EBPF.LogEnricher.AsyncWriterWorkers = 905
	cfg.EBPF.LogEnricher.AsyncWriterChannelLen = 906
	cfg.EBPF.LogEnricher.FieldNames = config.LogEnricherFieldNames{
		TraceID: "trace.id",
		SpanID:  "span.id",
	}
	cfg.EBPF.LogEnricher.PlainText = config.LogEnricherPlainTextConfig{
		Enabled:   false,
		Placement: config.LogEnricherPlacementPrefix,
		Multiline: config.LogEnricherMultilineLastLine,
	}

	cfg.Traces.TracesEndpoint = "http://traces.example:4317"
	cfg.Traces.BatchMaxSize = 907
	cfg.Traces.QueueSize = 908
	cfg.Traces.BatchTimeout = 909 * time.Millisecond
	cfg.Traces.BackOffInitialInterval = 910 * time.Millisecond
	cfg.Traces.BackOffMaxInterval = 911 * time.Second
	cfg.Traces.BackOffMaxElapsedTime = 912 * time.Second
	cfg.Traces.InsecureSkipVerify = true
	cfg.Traces.ReportersCacheLen = 913
	cfg.Traces.SamplerConfig.Name = services.SamplerTraceIDRatio
	cfg.Traces.SamplerConfig.Arg = "0.25"
	cfg.Traces.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationHTTP,
		instrumentations.InstrumentationKafka,
	}
	cfg.OTELMetrics.MetricsEndpoint = "https://metrics.example:4317"
	cfg.OTELMetrics.Interval = 914 * time.Millisecond
	cfg.OTELMetrics.ReportersCacheLen = 915
	cfg.OTELMetrics.TTL = 916 * time.Second
	cfg.OTELMetrics.InsecureSkipVerify = true
	cfg.OTELMetrics.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationHTTP,
	}
	cfg.Prometheus.Port = 917
	cfg.Prometheus.AllowServiceGraphSelfReferences = true
	cfg.Prometheus.SpanMetricsServiceCacheSize = 918
	cfg.Prometheus.ExtraResourceLabels = []string{"cloud.region"}
	cfg.Prometheus.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationRedis,
		instrumentations.InstrumentationDNS,
	}
	cfg.Metrics.Features = export.FeatureApplicationRED | export.FeatureNetwork

	cfg.NetworkFlows.Source = obi.EbpfSourceTC
	cfg.NetworkFlows.AgentIP = "192.0.2.1"
	cfg.NetworkFlows.AgentIPIface = obi.NetworkAgentIPIfaceLocal
	cfg.NetworkFlows.AgentIPType = "ipv4"
	cfg.NetworkFlows.Interfaces = []string{"eth0"}
	cfg.NetworkFlows.ExcludeInterfaces = []string{"lo", "docker0"}
	cfg.NetworkFlows.Protocols = []string{"tcp"}
	cfg.NetworkFlows.ExcludeProtocols = []string{"udp"}
	cfg.NetworkFlows.CacheMaxFlows = 300
	cfg.NetworkFlows.CacheActiveTimeout = 14 * time.Second
	cfg.NetworkFlows.Deduper = "none"
	cfg.NetworkFlows.DeduperFCTTL = 15 * time.Second
	cfg.NetworkFlows.Direction = "egress"
	cfg.NetworkFlows.Sampling = 16
	cfg.NetworkFlows.ListenInterfaces = obi.NetworkListenInterfacesPoll
	cfg.NetworkFlows.ListenPollPeriod = 17 * time.Second
	cfg.NetworkFlows.Print = true
	cfg.Attributes.MetricSpanNameAggregationLimit = 400

	doc, ext := RuntimeToV2(&cfg)

	require.Equal(t, "host.name", value(t, doc.Resource, "attributes", "0", "name"))
	require.Equal(t, "host-override", value(t, doc.Resource, "attributes", "0", "value"))
	require.Equal(t, "host.id", value(t, doc.Resource, "attributes", "1", "name"))
	require.Equal(t, "host-id-1", value(t, doc.Resource, "attributes", "1", "value"))
	require.Equal(t, 908, value(t, doc.TracerProvider, "processors", "0", "batch", "max_queue_size"))
	require.Equal(t, 907, value(t, doc.TracerProvider, "processors", "0", "batch", "max_export_batch_size"))
	require.Equal(t, int((909 * time.Millisecond).Milliseconds()), value(t, doc.TracerProvider, "processors", "0", "batch", "schedule_delay"))
	require.Equal(t, "http://traces.example:4317", value(t, doc.TracerProvider, "processors", "0", "batch", "exporter", "otlp_grpc", "endpoint"))
	require.Equal(t, true, value(t, doc.TracerProvider, "processors", "0", "batch", "exporter", "otlp_grpc", "tls", "insecure"))
	require.InEpsilon(t, 0.25, value(t, doc.TracerProvider, "sampler", "trace_id_ratio_based", "ratio"), 0.000001)
	require.Equal(t, int((914 * time.Millisecond).Milliseconds()), value(t, doc.MeterProvider, "readers", "0", "periodic", "interval"))
	require.Equal(t, "https://metrics.example:4317", value(t, doc.MeterProvider, "readers", "0", "periodic", "exporter", "otlp_grpc", "endpoint"))
	require.Equal(t, false, value(t, doc.MeterProvider, "readers", "0", "periodic", "exporter", "otlp_grpc", "tls", "insecure"))
	require.Equal(t, 917, value(t, doc.MeterProvider, "readers", "1", "pull", "exporter", "prometheus/development", "port"))

	require.Equal(t, 77, value(t, ext.Capture.Channels, "buffer_len"))
	require.Equal(t, schema.Duration(2*time.Second), value(t, ext.Capture.Channels, "send_timeout"))
	require.Equal(t, true, value(t, ext.Capture.Channels, "panic_on_send_timeout"))
	require.Equal(t, true, value(t, ext.Capture.Safety, "enforce_system_capabilities"))
	require.Equal(t, 400, value(t, ext.Capture.Limits, "metric_span_names"))

	require.Equal(t, schema.Duration(5*time.Second), value(t, ext.Capture.Policy, "poll_interval"))
	require.Equal(t, schema.Duration(6*time.Second), value(t, ext.Capture.Policy, "min_process_age"))
	require.Equal(t, true, value(t, ext.Capture.Engine, "pid_filter", "disabled"))
	require.Equal(t, 8, value(t, ext.Capture.Engine, "batching", "wakeup_len"))
	require.Equal(t, 8192, value(t, ext.Capture.Engine, "batching", "stats", "wakeup_bytes"))
	require.Equal(t, 9, value(t, ext.Capture.Engine, "batching", "batch_length"))
	require.Equal(t, schema.Duration(10*time.Second), value(t, ext.Capture.Engine, "batching", "batch_timeout"))
	require.Equal(t, config.ContextPropagationAll, value(t, ext.Capture.Engine, "propagation", "context_propagation"))
	require.Equal(t, config.TCBackendTCX, value(t, ext.Capture.Engine, "traffic", "control_backend"))
	require.Equal(t, true, value(t, ext.Capture.Engine, "traffic", "high_request_volume"))
	require.Equal(t, "/tmp/bpf", value(t, ext.Capture.Engine, "bpf_filesystem", "path"))
	require.Equal(t, "/host/sys/fs/cgroup", value(t, ext.Capture.Engine, "cgroup_filesystem", "path"))

	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "traces"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "metrics"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "kafka", "enabled", "traces"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "kafka", "enabled", "metrics"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "redis", "enabled", "traces"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "redis", "enabled", "metrics"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "dns", "enabled", "traces"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "dns", "enabled", "metrics"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "grpc", "enabled", "traces"))
	require.Equal(t, false, value(t, ext.Capture.Instrumentation, "grpc", "enabled", "metrics"))
	require.Equal(t, uint32(100), value(t, ext.Capture.Instrumentation, "http", "buffer_size"))
	require.Equal(t, uint32(101), value(t, ext.Capture.Instrumentation, "sql", "mysql", "buffer_size"))
	require.Equal(t, uint32(103), value(t, ext.Capture.Instrumentation, "sql", "mssql", "buffer_size"))
	require.Equal(t, 202, value(t, ext.Capture.Instrumentation, "sql", "mssql", "prepared_statements_cache_size"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "db", "sanitize_query_text"))
	require.Equal(t, true, value(t, ext.Capture.Instrumentation, "redis", "db_cache", "enabled"))
	require.Equal(t, 204, value(t, ext.Capture.Instrumentation, "kafka", "topic_uuid_cache_size"))
	require.Equal(t, uint32(106), value(t, ext.Capture.Instrumentation, "aerospike", "buffer_size"))
	require.Equal(t, config.CudaModeOn, value(t, ext.Capture.Instrumentation, "gpu", "enabled_mode"))

	require.Equal(t, false, value(t, ext.Capture.Runtimes, "go", "enabled"))
	require.Equal(t, false, value(t, ext.Capture.Runtimes, "go", "channel_links"))
	require.Equal(t, false, value(t, ext.Capture.Runtimes, "nodejs", "enabled"))
	require.Equal(t, false, value(t, ext.Capture.Runtimes, "java", "enabled"))
	require.Equal(t, true, value(t, ext.Capture.Runtimes, "rust", "enabled"))
	require.Equal(t, true, value(t, ext.Capture.Runtimes, "java", "debug", "bytecode_instrumentation"))
	require.Equal(t, schema.Duration(7*time.Second), value(t, ext.Capture.Runtimes, "java", "attach_timeout"))
	require.Equal(t, 913, value(t, ext.Capture.Telemetry, "traces", "reporters_cache_len"))
	require.Equal(t, 915, value(t, ext.Capture.Telemetry, "metrics", "reporters_cache_len"))
	require.Equal(t, schema.Duration(916*time.Second), value(t, ext.Capture.Telemetry, "metrics", "ttl"))

	require.Equal(t, true, value(t, ext.Capture.Network, "capture", "enabled"))
	require.Equal(t, schema.NetworkSourceTC, value(t, ext.Capture.Network, "capture", "source"))
	require.Equal(t, uint32(105), value(t, ext.Capture.Network, "capture", "buffer_size"))
	require.Equal(t, "192.0.2.1", value(t, ext.Capture.Network, "capture", "endpoint_identity", "agent_ip"))
	require.Equal(t, schema.AgentIPInterfaceLocal, value(t, ext.Capture.Network, "capture", "endpoint_identity", "agent_ip_interface"))
	require.Equal(t, []string{"eth0"}, value(t, ext.Capture.Network, "capture", "selection", "interfaces", "include"))
	require.Equal(t, []string{"udp"}, value(t, ext.Capture.Network, "capture", "selection", "protocols", "exclude"))
	require.Equal(t, schema.NetworkDirectionEgress, value(t, ext.Capture.Network, "capture", "selection", "direction"))
	require.Equal(t, 300, value(t, ext.Capture.Limits, "network_packets"))
	require.Equal(t, 300, value(t, ext.Capture.Network, "capture", "flow_lifecycle", "max_tracked_flows"))
	require.Equal(t, schema.DeduplicationStrategyNone, value(t, ext.Capture.Network, "capture", "flow_lifecycle", "deduplication", "strategy"))
	require.Equal(t, schema.Duration(15*time.Second), value(t, ext.Capture.Network, "capture", "flow_lifecycle", "deduplication", "first_come_ttl"))
	require.Equal(t, true, value(t, ext.Capture.Network, "capture", "diagnostics", "print_flows"))

	require.Equal(t, schema.KubernetesModeEnabled, value(t, ext.Enrich, "enrichers", "kubernetes", "mode"))
	require.Equal(t, "cluster-a", value(t, ext.Enrich, "enrichers", "kubernetes", "cluster_name"))
	require.Equal(t, "/etc/kube/config", value(t, ext.Enrich, "enrichers", "kubernetes", "auth", "kubeconfig_path"))
	require.Equal(t, schema.Duration(42*time.Second), value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "initial_sync_timeout"))
	require.Equal(t, schema.Duration(43*time.Second), value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "reconnect_initial_interval"))
	require.Equal(t, schema.Duration(44*time.Second), value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "resync_period"))
	require.Equal(t, []string{"node", "service"}, value(t, ext.Enrich, "enrichers", "kubernetes", "informers", "disabled"))
	require.Equal(t, true, value(t, ext.Enrich, "enrichers", "kubernetes", "drop_external"))
	require.Equal(t, schema.ResourceLabels(cfg.Attributes.Kubernetes.ResourceLabels), value(t, ext.Enrich, "enrichers", "kubernetes", "resource_labels"))
	require.Equal(t, "kube-cache:8999", value(t, ext.Enrich, "enrichers", "kubernetes", "metadata_cache", "address"))
	require.Equal(t, true, value(t, ext.Enrich, "enrichers", "kubernetes", "metadata_cache", "restrict_local_node"))
	require.Equal(t, "/tls/ca.crt", value(t, ext.Enrich, "enrichers", "kubernetes", "metadata_cache", "tls", "ca_file"))
	require.Equal(t, "app.kubernetes.io/name", value(t, ext.Enrich, "enrichers", "kubernetes", "metadata_cache", "source_labels", "service_name"))
	require.Equal(t, "{{ .Meta.Name }}", value(t, ext.Enrich, "enrichers", "kubernetes", "service_name_template"))
	require.Equal(t, []transform.Source{transform.SourceDNS, transform.SourceK8s}, value(t, ext.Enrich, "service_name", "sources"))
	require.Equal(t, 901, value(t, ext.Enrich, "service_name", "cache", "size"))
	require.Equal(t, schema.Duration(902*time.Second), value(t, ext.Enrich, "service_name", "cache", "ttl"))
	require.Equal(t, "unknown-out", value(t, ext.Enrich, "service_name", "unresolved_hosts", "names", "outgoing"))
	require.Equal(t, cfg.Attributes.Select, ext.Capture.Attributes.Select)
	require.Empty(t, ext.Enrich.Attributes.Select)
	require.Equal(t, schema.ExtraGroupAttributes(cfg.Attributes.ExtraGroupAttributes), value(t, ext.Enrich, "attributes", "extra_group_attributes"))
	require.Equal(t, schema.Duration(45*time.Second), value(t, ext.Enrich, "attributes", "metadata_retry", "timeout"))
	require.Equal(t, schema.Duration(46*time.Millisecond), value(t, ext.Enrich, "attributes", "metadata_retry", "start_interval"))
	require.Equal(t, schema.Duration(47*time.Second), value(t, ext.Enrich, "attributes", "metadata_retry", "max_interval"))

	require.Equal(t, true, value(t, ext.Correlation, "log_trace_annotation", "enabled"))
	require.Len(t, ext.Correlation.LogTraceAnnotation.Match, 1)
	require.Equal(t, []string{"/srv/*"}, ext.Correlation.LogTraceAnnotation.Match[0].Process.ExePathGlob)
	require.Equal(t, schema.Duration(903*time.Second), value(t, ext.Correlation, "log_trace_annotation", "cache", "ttl"))
	require.Equal(t, 904, value(t, ext.Correlation, "log_trace_annotation", "cache", "size"))
	require.Equal(t, 905, value(t, ext.Correlation, "log_trace_annotation", "async_writer", "workers"))
	require.Equal(t, 906, value(t, ext.Correlation, "log_trace_annotation", "async_writer", "channel_len"))
	require.Equal(t, "trace.id", value(t, ext.Correlation, "log_trace_annotation", "field_names", "trace_id"))
	require.Equal(t, "span.id", value(t, ext.Correlation, "log_trace_annotation", "field_names", "span_id"))
	require.Equal(t, false, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "enabled"))
	require.Equal(t, config.LogEnricherPlacementPrefix, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "placement"))
	require.Equal(t, config.LogEnricherMultilineLastLine, value(t, ext.Correlation, "log_trace_annotation", "plain_text", "multiline"))

	require.NotNil(t, doc.LogLevel)
	require.Equal(t, otelconfx.SeverityNumberDebug, *doc.LogLevel)
	require.Equal(t, schema.LogFormatJSON, value(t, ext.Daemon, "logging", "format"))
	require.Equal(t, schema.ConfigFormatYAML, value(t, ext.Daemon, "logging", "config_format"))
	require.Equal(t, debug.TracePrinterJSON, value(t, ext.Daemon, "logging", "debug_trace_output"))
	require.Equal(t, 6060, value(t, ext.Daemon, "profiling", "port"))
	require.Equal(t, schema.Duration(3*time.Second), value(t, ext.Daemon, "shutdown", "timeout"))
	require.Equal(t, imetrics.InternalMetricsExporterPrometheus, value(t, ext.Daemon, "internal_metrics", "exporter"))
	require.Equal(t, 9090, value(t, ext.Daemon, "internal_metrics", "prometheus", "port"))
	require.Equal(t, schema.Duration(4*time.Second), value(t, ext.Daemon, "internal_metrics", "bpf", "scrape_interval"))
	require.Equal(t, true, value(t, ext.Daemon, "telemetry", "metrics", "prometheus", "allow_service_graph_self_references"))
	require.Equal(t, 918, value(t, ext.Daemon, "telemetry", "metrics", "prometheus", "span_metrics_service_cache_size"))
	require.Equal(t, []string{"cloud.region"}, value(t, ext.Daemon, "telemetry", "metrics", "prometheus", "extra_resource_attributes"))
}

func TestRuntimeToV2NormalizesLogFormat(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.LogFormat = obi.LogFormat("JSON")

	_, ext := RuntimeToV2(&cfg)

	require.Equal(t, schema.LogFormatJSON, value(t, ext.Daemon, "logging", "format"))
}

func TestRuntimeToV2FallsBackOnUnsupportedLogFormats(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.LogFormat = obi.LogFormat("console")
	cfg.LogConfig = obi.LogConfigOption("text")

	_, ext := RuntimeToV2(&cfg)

	require.Equal(t, schema.LogFormatText, value(t, ext.Daemon, "logging", "format"))
	require.Equal(t, schema.ConfigFormatUnset, value(t, ext.Daemon, "logging", "config_format"))
}

func TestRuntimeToV2ApplicationFiltersByInstrumentation(t *testing.T) {
	t.Parallel()

	statusCode := 500
	cfg := defaultRuntimeConfig()
	cfg.Filters.Application = nil
	cfg.Filters.ApplicationByInstrumentation = filter.InstrumentationAttributeFamilyConfig{
		instrumentations.InstrumentationHTTP: {
			Traces: filter.AttributeFamilyConfig{
				"http.status_code": {Equals: &statusCode},
			},
		},
		instrumentations.InstrumentationSQL: {
			Metrics: filter.AttributeFamilyConfig{
				"service.name": {Match: "checkout-*"},
			},
		},
	}

	_, ext := RuntimeToV2(&cfg)

	require.Equal(t, schema.SignalFilters{
		Traces: schema.AttributeFilters{
			"http.status_code": {Equals: &statusCode},
		},
		Metrics: schema.AttributeFilters{},
	}, ext.Capture.Instrumentation.HTTP.Filters)
	require.Equal(t, schema.SignalFilters{
		Traces: schema.AttributeFilters{},
		Metrics: schema.AttributeFilters{
			"service.name": {Match: "checkout-*"},
		},
	}, ext.Capture.Instrumentation.SQL.Filters)
	require.Equal(t, schema.SignalFilters{
		Traces:  schema.AttributeFilters{},
		Metrics: schema.AttributeFilters{},
	}, ext.Capture.Instrumentation.GRPC.Filters)
}

func TestRuntimeToV2AdvancedCaptureParity(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.Discovery.DefaultExcludeInstrument = nil
	cfg.Discovery.ExcludeOTelInstrumentedServices = false
	cfg.Discovery.ExcludedLinuxSystemPaths = nil

	ports := services.IntEnum{}
	require.NoError(t, ports.UnmarshalText([]byte("8080,9090-9091")))
	exports := services.NewExportModes()
	exports.AllowMetrics()
	cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
		{
			OpenPorts:      ports,
			PIDs:           []uint32{1234, 5678},
			Languages:      services.NewGlob("{go,java}"),
			CmdArgs:        services.NewGlob("*--serve*"),
			Path:           services.NewGlob("/usr/bin/checkout"),
			ContainersOnly: true,
			Metadata: services.MetadataGlobMap{
				services.AttrNamespace:      globPtr("shop-*"),
				services.AttrDeploymentName: globPtr("checkout-*"),
			},
			PodLabels: map[string]*services.GlobAttr{
				"app": globPtr("checkout"),
			},
			PodAnnotations: map[string]*services.GlobAttr{
				"team": globPtr("payments"),
			},
			ExportModes: exports,
			Routes: &services.CustomRoutesConfig{
				Incoming: []string{"/orders/{id}"},
				Outgoing: []string{"/inventory/{id}"},
			},
		},
	}
	cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
		{
			Path: services.NewGlob("/tmp/*"),
		},
	}
	cfg.Discovery.ExcludeOTelInstrumentedServices = true
	cfg.Discovery.DefaultOtlpGRPCPort = 14317
	cfg.Discovery.ExcludedLinuxSystemPaths = []string{"/lib/systemd/", "/usr/sbin"}

	cfg.Routes.Unmatch = "path"
	cfg.Routes.Patterns = []string{"/products/{id}"}
	cfg.Routes.IgnorePatterns = []string{"/health"}
	cfg.Routes.IgnoredEvents = "traces"
	cfg.Routes.WildcardChar = "#"
	cfg.Routes.MaxPathSegmentCardinality = 22
	cfg.Discovery.RouteHarvesterTimeout = 23 * time.Second
	cfg.Discovery.DisabledRouteHarvesters = []services.RouteHarvesterLanguage{
		services.RouteHarvesterLanguageJava,
	}
	cfg.Discovery.RouteHarvestConfig.JavaHarvestDelay = 24 * time.Second

	eq := 500
	gt := 1024
	cfg.Filters.Application = filter.AttributeFamilyConfig{
		"http.status_code": {Equals: &eq},
		"service.name":     {Match: "checkout-*"},
	}
	cfg.Filters.Network = filter.AttributeFamilyConfig{
		"src.address": {NotMatch: "10.*"},
	}
	cfg.Filters.Stats = filter.AttributeFamilyConfig{
		"srtt": {GreaterThan: &gt},
	}

	cfg.EBPF.PayloadExtraction.HTTP.GraphQL.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.Elasticsearch.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.AWS.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.SQLPP.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.SQLPP.EndpointPatterns = []string{"/query", "/analytics"}
	cfg.EBPF.PayloadExtraction.HTTP.SQLPP.PreparedStatementsCacheSize = 77
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.OpenAI.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Anthropic.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Gemini.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Qwen.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Bedrock.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.MCP.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Embedding.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Rerank.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Retrieval.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Ollama.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.GenAI.Cohere.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.JSONRPC.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Enabled = true
	cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Policy.DefaultAction.Headers = config.HTTPParsingActionInclude
	cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Policy.DefaultAction.Body = config.HTTPParsingActionObfuscate
	cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Policy.DefaultObfuscationString = "[redacted]"
	jsonPath, err := config.NewJSONPathExpr("$.secret")
	require.NoError(t, err)
	cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Rules = []config.HTTPParsingRule{
		{
			Action: config.HTTPParsingActionObfuscate,
			Type:   config.HTTPParsingRuleTypeBody,
			Scope:  config.HTTPParsingScopeRequest,
			Match: config.HTTPParsingMatch{
				ObfuscationJSONPaths: []config.JSONPathExpr{jsonPath},
				Methods:              []config.HTTPMethod{config.HTTPMethodPOST},
			},
		},
	}

	require.NoError(t, yaml.Unmarshal([]byte("- cidr: 10.0.0.0/8\n  name: private\n"), &cfg.NetworkFlows.CIDRs))
	cfg.NetworkFlows.GeoIP.IPInfo.Path = "/var/lib/ipinfo.mmdb"
	cfg.NetworkFlows.GeoIP.MaxMindInfo.CountryPath = "/var/lib/country.mmdb"
	cfg.NetworkFlows.GeoIP.MaxMindInfo.ASNPath = "/var/lib/asn.mmdb"
	cfg.NetworkFlows.GeoIP.CacheLen = 77
	cfg.NetworkFlows.GeoIP.CacheTTL = 78 * time.Second
	cfg.NetworkFlows.ReverseDNS.Type = "local"
	cfg.NetworkFlows.ReverseDNS.CacheLen = 79
	cfg.NetworkFlows.ReverseDNS.CacheTTL = 80 * time.Second
	cfg.NetworkFlows.GuessPorts = "ordinal"

	require.NoError(t, yaml.Unmarshal([]byte("- cidr: 192.0.2.0/24\n  name: docs\n"), &cfg.Stats.CIDRs))
	cfg.Stats.AgentIP = "198.51.100.1"
	cfg.Stats.AgentIPIface = obi.NetworkAgentIPIfaceLocal
	cfg.Stats.AgentIPType = "ipv4"
	cfg.Stats.GeoIP.IPInfo.Path = "/var/lib/stats-ipinfo.mmdb"
	cfg.Stats.GeoIP.CacheLen = 81
	cfg.Stats.GeoIP.CacheTTL = 82 * time.Second
	cfg.Stats.ReverseDNS.Type = "ebpf"
	cfg.Stats.ReverseDNS.CacheLen = 83
	cfg.Stats.ReverseDNS.CacheTTL = 84 * time.Second
	cfg.Stats.Print = true

	_, ext := RuntimeToV2(&cfg)

	require.Equal(t, schema.CaptureActionExclude, value(t, ext.Capture.Policy, "default_action"))
	for _, direction := range []string{"incoming", "outgoing"} {
		require.Equal(t, services.RouteUnmatch(cfg.Routes.Unmatch), value(t, ext.Capture.Instrumentation, "http", "routes", direction, "unmatched"))
		require.Equal(t, []string{"/products/{id}"}, value(t, ext.Capture.Instrumentation, "http", "routes", direction, "patterns"))
		require.Equal(t, []string{"/health"}, value(t, ext.Capture.Instrumentation, "http", "routes", direction, "ignored_patterns"))
		require.Equal(t, services.RouteIgnoreMode(cfg.Routes.IgnoredEvents), value(t, ext.Capture.Instrumentation, "http", "routes", direction, "ignore_mode"))
		require.Equal(t, "#", value(t, ext.Capture.Instrumentation, "http", "routes", direction, "wildcard_char"))
		require.Equal(t, 22, value(t, ext.Capture.Instrumentation, "http", "routes", direction, "max_path_segment_cardinality"))
	}
	require.Equal(t, schema.Duration(23*time.Second), value(t, ext.Capture.Instrumentation, "http", "routes", "discovery", "timeout"))
	require.Equal(t, []services.RouteHarvesterLanguage{services.RouteHarvesterLanguageJava}, value(t, ext.Capture.Instrumentation, "http", "routes", "discovery", "disabled_languages"))
	require.Equal(t, schema.Duration(24*time.Second), value(t, ext.Capture.Instrumentation, "http", "routes", "discovery", "java", "delay"))

	statusCode := 500
	require.Equal(t, schema.AttributeFilter{Equals: &statusCode}, value(t, ext.Capture.Instrumentation, "http", "filters", "traces", "http.status_code"))
	require.Equal(t, schema.AttributeFilter{Match: "checkout-*"}, value(t, ext.Capture.Instrumentation, "kafka", "filters", "metrics", "service.name"))
	require.Equal(t, schema.AttributeFilter{NotMatch: "10.*"}, value(t, ext.Capture.Network, "capture", "filters", "traces", "src.address"))
	srtt := 1024
	require.Equal(t, schema.AttributeFilter{GreaterThan: &srtt}, value(t, ext.Capture.Network, "stats", "filters", "metrics", "srtt"))

	require.ElementsMatch(t, []string{
		"graphql", "elasticsearch", "aws_s3", "aws_sqs", "aws_sns", "sqlpp", "openai", "anthropic", "gemini",
		"qwen", "bedrock", "mcp", "embedding", "rerank", "retrieval", "ollama", "cohere", "jsonrpc", "enrichment",
	}, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "enabled"))
	require.Equal(t, []string{"/query", "/analytics"}, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "sqlpp", "endpoint_patterns"))
	require.Equal(t, 77, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "sqlpp", "prepared_statements_cache_size"))
	require.Equal(t, config.HTTPParsingActionInclude, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "enrichment", "policy", "default_action", "headers"))
	require.Equal(t, config.HTTPParsingActionObfuscate, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "enrichment", "policy", "default_action", "body"))
	require.Equal(t, "[redacted]", value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "enrichment", "policy", "obfuscation_string"))
	require.Equal(t, cfg.EBPF.PayloadExtraction.HTTP.Enrichment.Rules, value(t, ext.Capture.Instrumentation, "http", "payload_extraction", "enrichment", "rules"))

	require.Equal(t, schema.CIDRDefinitions{{CIDR: "10.0.0.0/8", Name: "private"}}, value(t, ext.Capture.Network, "capture", "selection", "cidrs"))
	require.Equal(t, cfg.NetworkFlows.GuessPorts, value(t, ext.Capture.Network, "capture", "flow_lifecycle", "guess_ports"))
	require.Equal(t, "/var/lib/ipinfo.mmdb", value(t, ext.Capture.Network, "capture", "enrichment", "geo_ip", "ipinfo", "path"))
	require.Equal(t, "/var/lib/country.mmdb", value(t, ext.Capture.Network, "capture", "enrichment", "geo_ip", "maxmind", "country_path"))
	require.Equal(t, "/var/lib/asn.mmdb", value(t, ext.Capture.Network, "capture", "enrichment", "geo_ip", "maxmind", "asn_path"))
	require.Equal(t, 77, value(t, ext.Capture.Network, "capture", "enrichment", "geo_ip", "cache", "size"))
	require.Equal(t, schema.Duration(78*time.Second), value(t, ext.Capture.Network, "capture", "enrichment", "geo_ip", "cache", "ttl"))
	require.Equal(t, schema.ReverseDNSModeLocal, value(t, ext.Capture.Network, "capture", "enrichment", "reverse_dns", "mode"))
	require.Equal(t, 79, value(t, ext.Capture.Network, "capture", "enrichment", "reverse_dns", "cache", "size"))

	require.Equal(t, "198.51.100.1", value(t, ext.Capture.Network, "stats", "endpoint_identity", "agent_ip"))
	require.Equal(t, schema.CIDRDefinitions{{CIDR: "192.0.2.0/24", Name: "docs"}}, value(t, ext.Capture.Network, "stats", "selection", "cidrs"))
	require.Equal(t, "/var/lib/stats-ipinfo.mmdb", value(t, ext.Capture.Network, "stats", "enrichment", "geo_ip", "ipinfo", "path"))
	require.Equal(t, schema.ReverseDNSModeEBPF, value(t, ext.Capture.Network, "stats", "enrichment", "reverse_dns", "mode"))
	require.Equal(t, true, value(t, ext.Capture.Network, "stats", "diagnostics", "print_stats"))

	require.Len(t, ext.Capture.Rules, 3)
	require.Equal(t, schema.CaptureActionExclude, ext.Capture.Rules[0].Action)
	require.Equal(t, []string{"/tmp/*"}, value(t, ext.Capture.Rules[0].Match, "process", "exe_path_glob"))
	require.Equal(t, 14317, value(t, ext.Capture.Rules[1].Match, "process", "exports_otlp", "port"))
	require.Equal(t, schema.CaptureActionInclude, ext.Capture.Rules[2].Action)
	require.Equal(t, ports, value(t, ext.Capture.Rules[2].Match, "process", "open_ports"))
	require.Equal(t, []uint32{1234, 5678}, value(t, ext.Capture.Rules[2].Match, "process", "target_pids"))
	require.Equal(t, []string{"go", "java"}, value(t, ext.Capture.Rules[2].Match, "process", "language_glob"))
	require.Equal(t, true, value(t, ext.Capture.Rules[2].Match, "process", "containers_only"))
	require.Equal(t, []string{"shop-*"}, value(t, ext.Capture.Rules[2].Match, "kubernetes", "namespace_glob"))
	require.Equal(t, []string{"checkout-*"}, value(t, ext.Capture.Rules[2].Match, "kubernetes", "metadata_glob", services.AttrDeploymentName))
	require.Equal(t, []string{"checkout"}, value(t, ext.Capture.Rules[2].Match, "kubernetes", "pod_labels", "app"))
	require.Equal(t, []string{"payments"}, value(t, ext.Capture.Rules[2].Match, "kubernetes", "pod_annotations", "team"))
	require.NotNil(t, ext.Capture.Rules[2].Refine.Exports)
	require.Equal(t, schema.ExportModeRefinement{Traces: false, Metrics: true}, *ext.Capture.Rules[2].Refine.Exports)
	require.NotNil(t, ext.Capture.Rules[2].Refine.HTTP)
	require.Equal(t, []string{"/orders/{id}"}, *ext.Capture.Rules[2].Refine.HTTP.Routes.Incoming.Patterns)
	require.Equal(t, []string{"/inventory/{id}"}, *ext.Capture.Rules[2].Refine.HTTP.Routes.Outgoing.Patterns)
}

func TestRuntimeToV2PreservesLogsExportMode(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	exports := services.NewExportModes()
	exports.AllowTraces()
	exports.AllowLogs()
	cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
		{Path: services.NewGlob("/app/*"), ExportModes: exports},
	}

	_, ext := RuntimeToV2(&cfg)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Len(t, got.Discovery.Instrument, 1)
	modes := got.Discovery.Instrument[0].ExportModes
	require.True(t, modes.CanExportTraces())
	require.True(t, modes.CanExportLogs())
	require.False(t, modes.CanExportMetrics())
}

func TestRuntimeToV2EffectiveDiscoveryCriteria(t *testing.T) {
	t.Parallel()

	t.Run("top-level glob selectors", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		require.NoError(t, cfg.Port.UnmarshalText([]byte("8080,9090-9091")))
		cfg.AutoTargetExe = services.NewGlob("/srv/*")
		cfg.AutoTargetLanguage = services.NewGlob("{go,java}")

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, schema.CaptureActionExclude, value(t, ext.Capture.Policy, "default_action"))
		require.Len(t, ext.Capture.Rules, 1)
		require.Equal(t, schema.CaptureActionInclude, ext.Capture.Rules[0].Action)
		require.Equal(t, cfg.Port, value(t, ext.Capture.Rules[0].Match, "process", "open_ports"))
		require.Equal(t, []string{"/srv/*"}, value(t, ext.Capture.Rules[0].Match, "process", "exe_path_glob"))
		require.Equal(t, []string{"go", "java"}, value(t, ext.Capture.Rules[0].Match, "process", "language_glob"))
	})

	t.Run("env-backed top-level glob selectors", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		require.NoError(t, cfg.AutoTargetExe.UnmarshalText([]byte("/srv/*")))
		require.NoError(t, cfg.AutoTargetLanguage.UnmarshalText([]byte("{go,java}")))

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, schema.CaptureActionExclude, value(t, ext.Capture.Policy, "default_action"))
		require.Len(t, ext.Capture.Rules, 1)
		require.Equal(t, schema.CaptureActionInclude, ext.Capture.Rules[0].Action)
		require.Equal(t, []string{"/srv/*"}, value(t, ext.Capture.Rules[0].Match, "process", "exe_path_glob"))
		require.Equal(t, []string{"go", "java"}, value(t, ext.Capture.Rules[0].Match, "process", "language_glob"))
	})

	t.Run("target pids selector", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		require.NoError(t, cfg.TargetPIDs.UnmarshalText([]byte("1234,5678")))

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, schema.CaptureActionExclude, value(t, ext.Capture.Policy, "default_action"))
		require.Len(t, ext.Capture.Rules, 1)
		require.Equal(t, []uint32{1234, 5678}, value(t, ext.Capture.Rules[0].Match, "process", "target_pids"))
	})

	t.Run("deprecated regex selectors", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		require.NoError(t, cfg.Port.UnmarshalText([]byte("8080")))
		cfg.Exec = services.NewRegexp("^/srv/fallback$")
		cfg.Discovery.Services = services.RegexDefinitionCriteria{
			{
				Path:      services.NewRegexp("^/srv/api$"),
				Languages: services.NewRegexp("go|java"),
				CmdArgs:   services.NewRegexp("--serve"),
				Metadata: services.MetadataRegexMap{
					services.AttrNamespace:      regexPtr("^shop$"),
					services.AttrDeploymentName: regexPtr("^checkout-.+$"),
				},
				PodLabels: map[string]*services.RegexpAttr{
					"app": regexPtr("^checkout$"),
				},
				PodAnnotations: map[string]*services.RegexpAttr{
					"team": regexPtr("^payments$"),
				},
			},
		}
		cfg.Discovery.ExcludeServices = services.RegexDefinitionCriteria{
			{
				PathRegexp: services.NewRegexp("^/tmp/.*$"),
			},
		}

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, schema.CaptureActionExclude, value(t, ext.Capture.Policy, "default_action"))
		require.Len(t, ext.Capture.Rules, 3)
		require.Equal(t, schema.CaptureActionExclude, ext.Capture.Rules[0].Action)
		require.Equal(t, "^/tmp/.*$", value(t, ext.Capture.Rules[0].Match, "process", "exe_path_regex"))
		require.Equal(t, schema.CaptureActionInclude, ext.Capture.Rules[1].Action)
		require.Equal(t, cfg.Port, value(t, ext.Capture.Rules[1].Match, "process", "open_ports"))
		require.Equal(t, "^/srv/fallback$", value(t, ext.Capture.Rules[1].Match, "process", "exe_path_regex"))
		require.Equal(t, schema.CaptureActionInclude, ext.Capture.Rules[2].Action)
		require.Equal(t, "^/srv/api$", value(t, ext.Capture.Rules[2].Match, "process", "exe_path_regex"))
		require.Equal(t, "go|java", value(t, ext.Capture.Rules[2].Match, "process", "language_regex"))
		require.Equal(t, "--serve", value(t, ext.Capture.Rules[2].Match, "process", "cmd_args_regex"))
		require.Equal(t, "^shop$", value(t, ext.Capture.Rules[2].Match, "kubernetes", "namespace_regex"))
		require.Equal(t, "^checkout-.+$", value(t, ext.Capture.Rules[2].Match, "kubernetes", "metadata_regex", services.AttrDeploymentName))
		require.Equal(t, "^checkout$", value(t, ext.Capture.Rules[2].Match, "kubernetes", "pod_labels_regex", "app"))
		require.Equal(t, "^payments$", value(t, ext.Capture.Rules[2].Match, "kubernetes", "pod_annotations_regex", "team"))
	})

	t.Run("language detection skips are not capture exclusions", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		ports := services.IntEnum{}
		require.NoError(t, ports.UnmarshalText([]byte("5000")))
		cfg.Discovery.Services = services.RegexDefinitionCriteria{
			{Path: services.NewRegexp("^/srv/api$")},
			{OpenPorts: ports},
		}
		cfg.Discovery.ExcludedLinuxSystemPaths = []string{"/opt/system+services/"}

		_, ext := RuntimeToV2(&cfg)

		const skippedProcess = "/opt/system+services/daemon"
		for _, rule := range ext.Capture.Rules {
			if rule.Action != schema.CaptureActionExclude {
				continue
			}
			require.NotEqual(t, "exclude-linux-system-paths", rule.Name)
			for _, pathGlob := range rule.Match.Process.ExePathGlob {
				require.False(t, glob.MustCompile(pathGlob).Match(skippedProcess))
			}
			require.False(t, rule.Match.Process.ExePathRegex != "" &&
				regexp.MustCompile(rule.Match.Process.ExePathRegex).
					MatchString(skippedProcess))
		}

		var portRule *schema.Rule
		for i := range ext.Capture.Rules {
			if ext.Capture.Rules[i].Match.Process.OpenPorts != nil {
				portRule = &ext.Capture.Rules[i]
				break
			}
		}
		require.NotNil(t, portRule)
		require.Equal(t, ".*", portRule.Match.Process.ExePathRegex)
		runtimeConfig, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.Equal(
			t,
			obi.DefaultConfig.Discovery.ExcludedLinuxSystemPaths,
			runtimeConfig.Discovery.ExcludedLinuxSystemPaths,
		)
	})

	t.Run("deprecated executable path preserves regex family", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Exec = services.NewRegexp("^/srv/api$")
		cfg.Discovery.DefaultExcludeInstrument = services.GlobDefinitionCriteria{
			{Path: services.NewGlob("/custom/{one,two}/service-??")},
			{
				Metadata: services.MetadataGlobMap{
					services.AttrNamespace: globPtr("prod-*"),
				},
				PodLabels: map[string]*services.GlobAttr{
					"app": globPtr("{api,worker}"),
				},
			},
		}
		cfg.Discovery.ExcludeOTelInstrumentedServices = false
		cfg.Discovery.ExcludedLinuxSystemPaths = nil

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, "^/srv/api$", ext.Capture.Rules[len(ext.Capture.Rules)-1].Match.Process.ExePathRegex)
		runtimeConfig, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.Len(t, runtimeConfig.Discovery.ExcludeServices, 2)
		require.True(t, runtimeConfig.Discovery.ExcludeServices[0].Path.MatchString("/custom/one/service-ab"))
		require.False(t, runtimeConfig.Discovery.ExcludeServices[0].Path.MatchString("/custom/three/service-ab"))
		require.True(t, runtimeConfig.Discovery.ExcludeServices[1].Metadata[services.AttrNamespace].MatchString("prod-east"))
		require.True(t, runtimeConfig.Discovery.ExcludeServices[1].PodLabels["app"].MatchString("worker"))
	})
	t.Run("unconvertible unicode glob exclusion is preserved as glob and rejected on round trip", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Exec = services.NewRegexp("^/srv/api$")
		cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
			{Path: services.NewGlob("/srv/é?")},
		}
		cfg.Discovery.DefaultExcludeInstrument = nil
		cfg.Discovery.ExcludeOTelInstrumentedServices = false
		cfg.Discovery.ExcludedLinuxSystemPaths = nil

		require.False(t, cfg.Discovery.ExcludeInstrument[0].Path.MatchString("/srv/éx"))
		err := ValidateMigratableGlobSelectors(&cfg)
		require.ErrorContains(t, err, "discovery.exclude_instrument[0].exe_path")
		require.ErrorContains(t, err, "/srv/é?")

		_, ext := RuntimeToV2(&cfg)
		require.Equal(t, []string{"/srv/é?"}, ext.Capture.Rules[0].Match.Process.ExePathGlob)
		require.Empty(t, ext.Capture.Rules[0].Match.Process.ExePathRegex)

		_, err = V2ToRuntime(ext)
		require.Error(t, err)
	})

	t.Run("unicode glob exclusion stays valid when no regex conversion is needed", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
			{Path: services.NewGlob("/srv/api")},
		}
		cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
			{Path: services.NewGlob("/srv/é?")},
		}
		cfg.Discovery.DefaultExcludeInstrument = nil
		cfg.Discovery.ExcludeOTelInstrumentedServices = false
		cfg.Discovery.ExcludedLinuxSystemPaths = nil

		require.NoError(t, ValidateMigratableGlobSelectors(&cfg))

		_, ext := RuntimeToV2(&cfg)
		require.Equal(t, []string{"/srv/é?"}, ext.Capture.Rules[0].Match.Process.ExePathGlob)
		runtimeConfig, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.Len(t, runtimeConfig.Discovery.ExcludeInstrument, 1)
		require.False(t, runtimeConfig.Discovery.ExcludeInstrument[0].Path.MatchString("/srv/éx"))
	})

	t.Run("invalid utf8 diverging glob exclusion is rejected on validation and round trip", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			pattern    string
			invalidSeq string
			literalRep string
		}{
			{pattern: "*a?", invalidSeq: "/srv/a\xff", literalRep: "/srv/a\xef\xbf\xbd"},
			{pattern: "*{a?,bb}", invalidSeq: "/srv/a\xff", literalRep: "/srv/a\xef\xbf\xbd"},
			{pattern: "*a[!/]", invalidSeq: "/srv/a\xff", literalRep: "/srv/a\xef\xbf\xbd"},
			{pattern: "prod-{api,worker}-[!0-9]", invalidSeq: "prod-api-\xff", literalRep: "prod-api-\xef\xbf\xbd"},
			{pattern: "*a[!a-z]", invalidSeq: "/srv/a\xff", literalRep: "/srv/a\xef\xbf\xbd"},
			{pattern: "a*[a-𐀀]", invalidSeq: "a\xff!", literalRep: "a\xef\xbf\xbd!"},
			{pattern: "{a*,bb}{c,dd}", invalidSeq: "a\xffc", literalRep: "a\xef\xbf\xbdc"},
		} {
			t.Run(tc.pattern, func(t *testing.T) {
				t.Parallel()

				cfg := defaultRuntimeConfig()
				cfg.Exec = services.NewRegexp("^/srv/api$")
				cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
					{Path: services.NewGlob(tc.pattern)},
				}
				cfg.Discovery.DefaultExcludeInstrument = nil
				cfg.Discovery.ExcludeOTelInstrumentedServices = false
				cfg.Discovery.ExcludedLinuxSystemPaths = nil

				// Confirm legacyglob distinguishes the single invalid byte from literal U+FFFD.
				wantInvalid := tc.pattern != "{a*,bb}{c,dd}"
				require.Equal(t, wantInvalid, cfg.Discovery.ExcludeInstrument[0].Path.MatchString(tc.invalidSeq))
				require.Equal(t, !wantInvalid, cfg.Discovery.ExcludeInstrument[0].Path.MatchString(tc.literalRep))

				err := ValidateMigratableGlobSelectors(&cfg)
				require.ErrorContains(t, err, "discovery.exclude_instrument[0].exe_path")
				require.ErrorContains(t, err, tc.pattern)

				_, ext := RuntimeToV2(&cfg)
				require.Equal(t, []string{tc.pattern}, ext.Capture.Rules[0].Match.Process.ExePathGlob)
				require.Empty(t, ext.Capture.Rules[0].Match.Process.ExePathRegex)

				_, err = V2ToRuntime(ext)
				require.Error(t, err)
			})
		}
	})

	t.Run("compiled empty glob exclusion is preserved distinctly from unset", func(t *testing.T) {
		t.Parallel()

		for _, mode := range []string{"regex", "glob"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()

				cfg := defaultRuntimeConfig()
				if mode == "regex" {
					cfg.Exec = services.NewRegexp("^/srv/api$")
				} else {
					cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
						{Path: services.NewGlob("/srv/api")},
					}
				}
				cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
					{Path: services.NewGlob(""), CmdArgs: services.NewGlob("worker")},
					{Path: services.NewGlob("")},
					{CmdArgs: services.NewGlob("worker")},
				}
				cfg.Discovery.DefaultExcludeInstrument = nil
				cfg.Discovery.ExcludeOTelInstrumentedServices = false
				cfg.Discovery.ExcludedLinuxSystemPaths = nil

				require.NoError(t, ValidateMigratableGlobSelectors(&cfg))

				_, ext := RuntimeToV2(&cfg)
				runtimeConfig, err := V2ToRuntime(ext)
				require.NoError(t, err)

				if mode == "regex" {
					require.Len(t, runtimeConfig.Discovery.ExcludeServices, 3)
					require.True(t, runtimeConfig.Discovery.ExcludeServices[0].Path.MatchString(""))
					require.False(t, runtimeConfig.Discovery.ExcludeServices[0].Path.MatchString("/srv/api"))
					require.True(t, runtimeConfig.Discovery.ExcludeServices[0].CmdArgs.MatchString("worker"))
					require.True(t, runtimeConfig.Discovery.ExcludeServices[1].Path.MatchString(""))
					require.False(t, runtimeConfig.Discovery.ExcludeServices[1].Path.MatchString("/srv/api"))
					require.False(t, runtimeConfig.Discovery.ExcludeServices[2].Path.IsSet())
					require.True(t, runtimeConfig.Discovery.ExcludeServices[2].CmdArgs.MatchString("worker"))
				} else {
					require.Len(t, runtimeConfig.Discovery.ExcludeInstrument, 3)
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[0].Path.IsSet())
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[0].Path.MatchString(""))
					require.False(t, runtimeConfig.Discovery.ExcludeInstrument[0].Path.MatchString("/srv/api"))
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[0].CmdArgs.MatchString("worker"))
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[1].Path.IsSet())
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[1].Path.MatchString(""))
					require.False(t, runtimeConfig.Discovery.ExcludeInstrument[1].Path.MatchString("/srv/api"))
					require.False(t, runtimeConfig.Discovery.ExcludeInstrument[2].Path.IsSet())
					require.True(t, runtimeConfig.Discovery.ExcludeInstrument[2].CmdArgs.MatchString("worker"))
				}
			})
		}
	})

	t.Run("negated repeat over 1000 compiles and preserves exact length matching", func(t *testing.T) {
		t.Parallel()

		pattern := strings.Repeat("[!a]", 1001)
		cfg := defaultRuntimeConfig()
		cfg.Exec = services.NewRegexp("^/srv/api$")
		cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
			{Path: services.NewGlob(pattern)},
		}
		cfg.Discovery.DefaultExcludeInstrument = nil
		cfg.Discovery.ExcludeOTelInstrumentedServices = false
		cfg.Discovery.ExcludedLinuxSystemPaths = nil

		require.NoError(t, ValidateMigratableGlobSelectors(&cfg))

		_, ext := RuntimeToV2(&cfg)
		runtimeConfig, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.Len(t, runtimeConfig.Discovery.ExcludeServices, 1)
		matcher := runtimeConfig.Discovery.ExcludeServices[0].Path
		require.False(t, matcher.MatchString(strings.Repeat("b", 1000)))
		require.True(t, matcher.MatchString(strings.Repeat("b", 1001)))
		require.False(t, matcher.MatchString(strings.Repeat("b", 1002)))
		require.False(t, matcher.MatchString(strings.Repeat("b", 1000)+"a"))
		require.True(t, matcher.MatchString(strings.Repeat("b", 1000)+"\xff"))
		require.True(t, matcher.MatchString(strings.Repeat("b", 1000)+"\xef\xbf\xbd"))
	})
}

func TestGlobPatternsRegexMatchesGlobSemantics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		patterns   []string
		candidates []string
	}{
		{patterns: []string{""}, candidates: []string{"", "a", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"*"}, candidates: []string{"", "any/path", "line\nbreak", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"service-??"}, candidates: []string{"service-ab", "service-a", "xservice-ab", "service-é", "service-éx", "service-xé", "service-éé", "service-\xff\xfe", "service-\xef\xbf\xbd", "service-\xef\xbf\xbd\xef\xbf\xbd"}},
		{patterns: []string{"*otelcol-contrib[!/]*"}, candidates: []string{"otelcol-contrib", "otelcol-contrib/", "otelcol-contrib/foo", "otelcol-contrib-foo", "otelcol-contribé", "otelcol-contribé/", "otelcol-contrib\xff", "otelcol-contrib\xef\xbf\xbd"}},
		{patterns: []string{"{[a,b],c}"}, candidates: []string{"a", "b", "c", "[a"}},
		{patterns: []string{`{a\,b,c}`}, candidates: []string{"a,b", "a", "c"}},
		{patterns: []string{`literal\*`}, candidates: []string{"literal*", "literal-value"}},
		{patterns: []string{"api-*", "worker-??"}, candidates: []string{"api-one", "worker-ab", "worker-a", "other", "worker-éx", "worker-\xff\xfe", "worker-\xef\xbf\xbd"}},
		{patterns: []string{"?"}, candidates: []string{"", "a", "é", "ab", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"[!a]"}, candidates: []string{"", "a", "b", "é", "ab", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"[!a-z]"}, candidates: []string{"", "a", "A", "é", "ab", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"[!a][!a]"}, candidates: []string{"", "a", "x", "xx", "ax", "xa", "aa", "éé", "\xff\xfe", "\xef\xbf\xbd\xef\xbf\xbd"}},
		{patterns: []string{"[!é][!é]"}, candidates: []string{"", "é", "a", "aa", "éa", "aé", "éé", "\xff\xfe", "\xef\xbf\xbd\xef\xbf\xbd"}},
		{patterns: []string{"a{b,c}??"}, candidates: []string{"ab12", "ac12", "abéx", "abé", "ab123", "ab\xff\xfe", "ab\xef\xbf\xbd"}},
		{patterns: []string{"*[!é]*"}, candidates: []string{"", "é", "a", "éa", "aé", "éé", "\xff", "\xef\xbf\xbd"}},
		{patterns: []string{"/srv/é*"}, candidates: []string{"/srv/é", "/srv/éx", "/srv/ex"}},
		{patterns: []string{"[a-𐀀]"}, candidates: []string{"", "`", "a", "é", "中", "\ufffd", "\xff", "𐀀", "𐀁", "ab"}},
		{patterns: []string{"[\ufffc-\ufffe]"}, candidates: []string{"", "\ufffb", "\ufffc", "\ufffd", "\xff", "\ufffe", "\uffff", "a"}},
		{patterns: []string{"[!\ufffc-\ufffe]"}, candidates: []string{"", "\ufffb", "\ufffc", "\ufffd", "\xff", "\ufffe", "\uffff", "a"}},
		{patterns: []string{"[!a-𐀀]"}, candidates: []string{"", "`", "a", "é", "中", "\ufffd", "\xff", "𐀀", "𐀁", "ab"}},
		{patterns: []string{"b{[a-𐀀],cc}"}, candidates: []string{"", "b", "ba", "b𐀀", "bcc", "bc", "b\xff", "b\xef\xbf\xbd"}},
		{patterns: []string{"{[a-𐀀],cc}b"}, candidates: []string{"", "b", "ab", "𐀀b", "ccb", "cb", "\xffb", "\xef\xbf\xbdb"}},
		{patterns: []string{"*a?*"}, candidates: []string{"", "a", "ab", "a\xff", "a\xef\xbf\xbd", "xa\xffy"}},
		{patterns: []string{"a{b,?}"}, candidates: []string{"", "ab", "ax", "a\xff", "a\xef\xbf\xbd", "aé", "a\xff\xfe"}},
		{patterns: []string{strings.Repeat("[!a]", 1001)}, candidates: []string{strings.Repeat("b", 1000), strings.Repeat("b", 1001), strings.Repeat("b", 1002), strings.Repeat("b", 1000) + "a", strings.Repeat("b", 1000) + "\xff", strings.Repeat("b", 1000) + "\xef\xbf\xbd", strings.Repeat("b", 1000) + "é"}},
		{patterns: []string{"/srv/*/foo"}, candidates: []string{"", "/srv/foo", "/srv//foo", "/srv/x/foo", "/srv/é/foo", "/srv/fo"}},
		{patterns: []string{"ab*ba"}, candidates: []string{"", "a", "ab", "ba", "aba", "abba", "abxba", "ababa"}},
		{patterns: []string{"a*a"}, candidates: []string{"", "a", "aa", "aba", "ab", "ba"}},
		{patterns: []string{"aba*aba"}, candidates: []string{"", "aba", "ababa", "abaaba", "abaxaba", "abba"}},
		{patterns: []string{"é*é"}, candidates: []string{"", "é", "éé", "éxé", "e"}},
		{patterns: []string{"a*a{b,cc}"}, candidates: []string{"", "ab", "aab", "acc", "aacc", "axacc", "ac"}},
		{patterns: []string{".+*+."}, candidates: []string{"", ".+.", ".++.", ".+x+.", ".+"}},
		{patterns: []string{"{{a,bb},ccc}"}, candidates: []string{"", "a", "b", "bb", "ccc", "cc"}},
		{patterns: []string{"{a,bb}*{c,dd}"}, candidates: []string{"", "a", "c", "ac", "axc", "bbdd", "bbxdd", "bc"}},
		{patterns: []string{"{a,b}*"}, candidates: []string{"", "a", "b", "ax", "bx", "c"}},
		{patterns: []string{"*{a,b}"}, candidates: []string{"", "a", "b", "xa", "xb", "c"}},
	}

	for _, test := range tests {
		expr, err := globPatternsRegex(test.patterns)
		require.NoError(t, err, "patterns %v", test.patterns)
		converted := regexp.MustCompile(expr)
		for _, candidate := range test.candidates {
			want := false
			for _, pattern := range test.patterns {
				if glob.MustCompile(pattern).Match(candidate) {
					want = true
					break
				}
			}
			require.Equal(t, want, converted.MatchString(candidate), "candidate %q for %v (regex %q)", candidate, test.patterns, expr)
		}
	}
}

func TestGlobPatternsRegexRejectsUnconvertibleLegacySemantics(t *testing.T) {
	t.Parallel()

	patterns := []string{
		"/srv/é?",
		"é?",
		"?é",
		"?b",
		"a?b",
		"[éx]?",
		"[é-ÿ]?",
		"a[éx]b",
		"a[é-ÿ]b",
		"a*é?",
		"*é?",
		"é?*",
		"[a-z]é",
		"?[a-z]",
		"?[!a]",
		"[!b]a",
		"a[!é]",
		"a[!é-ÿ]",
		"[!ab][!ab]",
		"[!ab][!ab][!ab]",
		"{é,x}?",
		"/srv/é{a,b}",
		"a{é?,b?}",
		"{/srv/é?,/srv/api}",
		"*service-?",
		"*service-??",
		"*a?",
		"*{a?,bb}",
		"*a[!/]",
		"*a[!a-z]",
		"*a{b,?}",
		"*a{[!b],c}",
		"prod-{api,worker}-[!0-9]",
		"*[!a]",
		"*{[!a],b}",
		"a*[a-𐀀]",
		"*{[a-𐀀],cc}",
		"{a*,bb}{c,dd}",
		"worker-??*",
		"a*b?c",
		"*a?b*",
		"a{}b",
		"a*{b,}",
		"*{,a}",
		"*{,b}a",
		"{a,*}{a,}",
		"**{a,*}",
		"{a,*}{a,*}",
		"/{a,b}**{a,}",
		"a*{,b}c",
		"中*{,a}",
		"x*{?,bb}",
		"{aba}{{a,b?},(}",
		"aba{{a,b?},[!ab]}",
		`{\{a\,b\},[!a-z],[a]}{a,b,}\*{{?,bb},/foo}`,
		"{[ab]}{{a,bb},/srv/}",
		"{{a,bb},ccc}*",
		"{{a,bb},ccc}x",
		strings.Repeat("a", 120) + "*" + strings.Repeat("a", 120),
	}

	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()

			expr, err := globPatternsRegex([]string{pattern})
			require.Error(t, err, "expected pattern %q to be rejected, got regex %q", pattern, expr)
			require.Empty(t, expr)
		})
	}
}

func TestRuntimeToV2HTTPBodySizeMetrics(t *testing.T) {
	t.Parallel()

	t.Run("application_red alone leaves them off", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Metrics.Features = export.FeatureApplicationRED

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, false, value(t, ext.Capture.Instrumentation, "http", "enabled", "body_size_metrics"))
	})

	t.Run("application_sizes turns them on", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Metrics.Features = export.FeatureApplicationRED | export.FeatureApplicationSizes

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "body_size_metrics"))
	})

	// the default configuration uses the "application" bundle, so the key has to come out
	// enabled for a deployment that never touched metrics.features
	t.Run("default configuration keeps them on", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "body_size_metrics"))
	})
}

func TestRuntimeToV2RequestPhaseSpansRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		httpDisabled bool
	}{
		{name: "enabled"},
		{name: "HTTP disabled", httpDisabled: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := defaultRuntimeConfig()
			cfg.Traces.DisableHTTPRequestPhaseSpans = tt.httpDisabled

			doc, _ := RuntimeToV2(&cfg)

			data, err := yaml.Marshal(doc)
			require.NoError(t, err)

			parsedDoc, parsedExt, err := schema.ParseStandaloneYAML(data)
			require.NoError(t, err)

			require.Equal(t, !tt.httpDisabled, value(t, parsedExt.Capture.Instrumentation, "http", "enabled", "request_phase_spans"))

			got, err := DocumentToRuntime(parsedDoc)
			require.NoError(t, err)

			require.Equal(t, tt.httpDisabled, got.Traces.DisableHTTPRequestPhaseSpans)
		})
	}
}

func TestRuntimeToV2ISO8583TraceWildcard(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.Traces.Instrumentations = []instrumentations.Instrumentation{instrumentations.InstrumentationALL}
	_, ext := RuntimeToV2(&cfg)
	iso := ext.Capture.Instrumentation.ISO8583.Enabled
	require.True(t, iso.Traces)
	require.False(t, iso.Metrics)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.True(t, instrumentations.NewInstrumentationSelection(got.Traces.Instrumentations).ISO8583Enabled())
	require.False(t, instrumentations.NewMetricInstrumentationSelection(got.OTELMetrics.Instrumentations).ISO8583Enabled())
	require.False(t, instrumentations.NewMetricInstrumentationSelection(got.Prometheus.Instrumentations).ISO8583Enabled())
}

func TestRuntimeToV2MetricInstrumentationsUseEnabledExporters(t *testing.T) {
	t.Parallel()

	t.Run("ignores disabled exporter defaults", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318"
		cfg.OTELMetrics.Instrumentations = []instrumentations.Instrumentation{
			instrumentations.InstrumentationHTTP,
		}

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "metrics"))
		require.Equal(t, false, value(t, ext.Capture.Instrumentation, "grpc", "enabled", "metrics"))
		require.Equal(t, false, value(t, ext.Capture.Instrumentation, "sql", "enabled", "metrics"))
		require.Equal(t, false, value(t, ext.Capture.Instrumentation, "redis", "enabled", "metrics"))
	})

	t.Run("unions enabled exporters", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318"
		cfg.OTELMetrics.Instrumentations = []instrumentations.Instrumentation{
			instrumentations.InstrumentationHTTP,
		}
		cfg.Prometheus.Port = 9090
		cfg.Prometheus.Instrumentations = []instrumentations.Instrumentation{
			instrumentations.InstrumentationRedis,
		}

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Instrumentation, "http", "enabled", "metrics"))
		require.Equal(t, true, value(t, ext.Capture.Instrumentation, "redis", "enabled", "metrics"))
		require.Equal(t, false, value(t, ext.Capture.Instrumentation, "grpc", "enabled", "metrics"))
	})
}

func TestRuntimeToV2StatsEnablementAndFeatures(t *testing.T) {
	t.Parallel()

	t.Run("preserves features even without enabled metrics endpoint", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Metrics.Features = export.FeatureStats

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, false, value(t, ext.Capture.Network, "stats", "enabled"))
		require.ElementsMatch(t, []string{
			"tcp_rtt",
			"tcp_failed_connections",
			"tcp_successful_connections",
			"tcp_retransmits",
			"tcp_io",
		}, value(t, ext.Capture.Network, "stats", "features"))
	})

	t.Run("enables aggregate stats with metrics endpoint", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Prometheus.Port = 9090
		cfg.Metrics.Features = export.FeatureStats

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Network, "stats", "enabled"))
		require.ElementsMatch(t, []string{
			"tcp_rtt",
			"tcp_failed_connections",
			"tcp_successful_connections",
			"tcp_retransmits",
			"tcp_io",
		}, value(t, ext.Capture.Network, "stats", "features"))
	})

	t.Run("exports the v2-only resets family", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.Prometheus.Port = 9090
		cfg.Metrics.Features = export.FeatureStatsTCPResets

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Network, "stats", "enabled"))
		require.ElementsMatch(t, []string{"tcp_resets"}, value(t, ext.Capture.Network, "stats", "features"))
	})

	t.Run("preserves individual stat families", func(t *testing.T) {
		t.Parallel()

		cfg := defaultRuntimeConfig()
		cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318"
		cfg.Metrics.Features = export.FeatureStatsTCPRtt | export.FeatureStatsTCPRetransmits

		_, ext := RuntimeToV2(&cfg)

		require.Equal(t, true, value(t, ext.Capture.Network, "stats", "enabled"))
		require.ElementsMatch(t, []string{"tcp_rtt", "tcp_retransmits"}, value(t, ext.Capture.Network, "stats", "features"))
	})
}

func TestRuntimeToV2DocumentParsesAsStandaloneV2(t *testing.T) {
	t.Parallel()

	doc, _ := RuntimeToV2(nil)

	data, err := yaml.Marshal(doc)
	require.NoError(t, err)
	require.NotContains(t, string(data), "tracer_provider: null")
	require.NotContains(t, string(data), "meter_provider: null")
	require.NotContains(t, string(data), "rules: null")
	require.NotContains(t, string(data), "telemetry: null")
	require.NotContains(t, string(data), "refine: {}")
	require.NotContains(t, string(data), "additionalproperties")

	parsedDoc, parsedExt, err := schema.ParseStandaloneYAML(data)
	require.NoError(t, err)
	require.NotEmpty(t, parsedDoc.TracerProvider.Processors)
	require.NotEmpty(t, parsedDoc.MeterProvider.Readers)
	require.True(t, parsedDoc.HasLogLevel())
	require.NotNil(t, parsedDoc.LogLevel)
	require.Equal(t, otelconfx.SeverityNumberInfo, *parsedDoc.LogLevel)
	require.NotNil(t, parsedExt.Capture.Rules)
	require.Equal(t, "1.0", parsedDoc.FileFormat)
	require.Equal(t, schema.SupportedVersion, parsedExt.Version)
	require.Equal(t, schema.CaptureActionInclude, parsedExt.Capture.Policy.DefaultAction)
	require.Equal(t, config.TCBackendAuto, value(t, parsedExt.Capture.Engine, "traffic", "control_backend"))
}

func value(t *testing.T, root any, path ...string) any {
	t.Helper()

	cur := root
	for _, key := range path {
		value := reflect.ValueOf(cur)
		for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
			require.Falsef(t, value.IsNil(), "nil value at %q in %v", key, path)
			value = value.Elem()
		}

		if value.Kind() == reflect.Slice || value.Kind() == reflect.Array {
			idx, err := strconv.Atoi(key)
			require.NoErrorf(t, err, "expected slice index at %q in %v", key, path)
			require.GreaterOrEqualf(t, idx, 0, "slice index %q out of range in %v", key, path)
			require.Lessf(t, idx, value.Len(), "slice index %q out of range in %v", key, path)
			cur = value.Index(idx).Interface()
			continue
		}

		if value.Kind() == reflect.Map {
			mapKey := reflect.ValueOf(key)
			require.Truef(t, mapKey.Type().AssignableTo(value.Type().Key()), "expected string-keyed map at %q in %v", key, path)
			item := value.MapIndex(mapKey)
			require.Truef(t, item.IsValid(), "missing key %q in %v", key, path)
			cur = item.Interface()
			continue
		}

		require.Equalf(t, reflect.Struct, value.Kind(), "expected struct at %q in %v", key, path)
		field, ok := fieldByYAMLName(value, key)
		require.Truef(t, ok, "missing field %q in %v", key, path)
		cur = field.Interface()
	}
	return plainValue(cur)
}

func plainValue(cur any) any {
	value := reflect.ValueOf(cur)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return nil
	}
	return value.Interface()
}

func fieldByYAMLName(value reflect.Value, name string) (reflect.Value, bool) {
	valueType := value.Type()
	for i := range value.NumField() {
		field := valueType.Field(i)
		if field.PkgPath != "" {
			continue
		}
		if field.Anonymous && strings.Contains(field.Tag.Get("yaml"), ",inline") {
			if inlined, ok := fieldByYAMLName(value.Field(i), name); ok {
				return inlined, true
			}
			continue
		}
		if yamlName(field) == name {
			return value.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func yamlName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
	if name == "" {
		return field.Name
	}
	return name
}

func globPtr(pattern string) *services.GlobAttr {
	glob := services.NewGlob(pattern)
	return &glob
}

func regexPtr(pattern string) *services.RegexpAttr {
	regex := services.NewRegexp(pattern)
	return &regex
}

func minimalSelectionConfig() obi.Config {
	cfg := defaultRuntimeConfig()
	cfg.Discovery.DefaultExcludeInstrument = nil
	cfg.Discovery.DefaultExcludeServices = nil
	cfg.Discovery.ExcludeOTelInstrumentedServices = false
	cfg.Discovery.ExcludedLinuxSystemPaths = nil
	return cfg
}

func defaultRuntimeConfig() obi.Config {
	cfg := obi.DefaultConfig
	if cfg.Routes != nil {
		routes := *cfg.Routes
		cfg.Routes = &routes
	}
	if cfg.NameResolver != nil {
		nameResolver := *cfg.NameResolver
		cfg.NameResolver = &nameResolver
	}
	return cfg
}

func keys(root any) []string {
	value := reflect.ValueOf(root)
	for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		value = value.Elem()
	}

	if value.Kind() == reflect.Map {
		out := make([]string, 0, value.Len())
		iter := value.MapRange()
		for iter.Next() {
			out = append(out, iter.Key().String())
		}
		return out
	}

	out := make([]string, 0, value.NumField())
	valueType := value.Type()
	for i := range value.NumField() {
		field := valueType.Field(i)
		if field.PkgPath == "" {
			out = append(out, yamlName(field))
		}
	}
	return out
}

func TestMigratedV1PreservesNameResolverDefaults(t *testing.T) {
	cfg := obi.DefaultConfig
	_, ext := RuntimeToV2(&cfg)
	migrated, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, []transform.Source{transform.SourceK8s, transform.SourceECS}, migrated.NameResolver.Sources)
}

func TestRuntimeToV2PreservesEmptyKubernetesMapEntries(t *testing.T) {
	t.Parallel()

	allUnsetGlobs := func() services.MetadataGlobMap {
		out := make(services.MetadataGlobMap, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			out[key] = &services.GlobAttr{}
		}
		return out
	}
	allUnsetRegexes := func() services.MetadataRegexMap {
		out := make(services.MetadataRegexMap, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			out[key] = &services.RegexpAttr{}
		}
		return out
	}
	allCompiledEmptyRegexes := func() services.MetadataRegexMap {
		out := make(services.MetadataRegexMap, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			out[key] = regexPtr("")
		}
		return out
	}
	matchesAttrs := func(sel services.Selector, meta, labels, annotations map[string]string) bool {
		for k, m := range sel.RangeMetadata() {
			if v, ok := meta[k]; !ok || !m.MatchString(v) {
				return false
			}
		}
		for k, m := range sel.RangePodLabels() {
			if v, ok := labels[k]; !ok || !m.MatchString(v) {
				return false
			}
		}
		for k, m := range sel.RangePodAnnotations() {
			if v, ok := annotations[k]; !ok || !m.MatchString(v) {
				return false
			}
		}
		return true
	}
	roundTrip := func(t *testing.T, cfg *obi.Config) (*schema.Document, *obi.Config) {
		t.Helper()
		doc, _ := RuntimeToV2(cfg)
		raw, err := yaml.Marshal(doc)
		require.NoError(t, err)
		parsedDoc, _, err := schema.ParseStandaloneYAML(raw)
		require.NoError(t, err)
		rt, err := DocumentToRuntime(parsedDoc)
		require.NoError(t, err)
		return parsedDoc, rt
	}

	t.Run("glob mode preserves unset entries across all kubernetes maps and rules", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
			{
				Path:           services.NewGlob("/srv/api*"),
				Metadata:       allUnsetGlobs(),
				PodLabels:      map[string]*services.GlobAttr{"team": {}},
				PodAnnotations: map[string]*services.GlobAttr{"owner": {}},
			},
		}
		cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
			{
				Path:           services.GlobAttr{},
				Metadata:       allUnsetGlobs(),
				PodLabels:      map[string]*services.GlobAttr{"team": {}},
				PodAnnotations: map[string]*services.GlobAttr{"owner": {}},
			},
		}
		cfg.Discovery.DefaultExcludeInstrument = services.GlobDefinitionCriteria{
			{
				Metadata: services.MetadataGlobMap{
					services.AttrNamespace: {},
				},
			},
		}

		doc, rt := roundTrip(t, &cfg)
		rules := doc.Extensions.OBI.Capture.Rules
		require.Len(t, rules, 3)
		require.Equal(t, []string{"*"}, rules[0].Match.Kubernetes.NamespaceGlob)
		require.Empty(t, rules[0].Match.Process.ExePathGlob)
		require.Equal(t, "exclude-obi-and-collectors", rules[1].Name)

		require.Len(t, rt.Discovery.Instrument, 1)
		require.Len(t, rt.Discovery.ExcludeInstrument, 2)
		require.False(t, rt.Discovery.ExcludeInstrument[0].Path.IsSet())

		fullMeta := make(map[string]string, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			fullMeta[key] = "x"
		}
		for _, sel := range []*services.GlobAttributes{&rt.Discovery.Instrument[0], &rt.Discovery.ExcludeInstrument[0]} {
			require.Len(t, sel.Metadata, len(services.AllowedAttributeNames))
			require.Len(t, sel.PodLabels, 1)
			require.Len(t, sel.PodAnnotations, 1)
			require.False(t, matchesAttrs(sel, nil, map[string]string{"team": "x"}, map[string]string{"owner": "x"}))
			require.False(t, matchesAttrs(sel, fullMeta, nil, map[string]string{"owner": "x"}))
			require.False(t, matchesAttrs(sel, fullMeta, map[string]string{"team": "x"}, nil))
			for key := range services.AllowedAttributeNames {
				missing := make(map[string]string, len(fullMeta))
				for k, v := range fullMeta {
					if k != key {
						missing[k] = v
					}
				}
				require.Falsef(t, matchesAttrs(sel, missing, map[string]string{"team": "x"}, map[string]string{"owner": "x"}), "missing %s", key)
			}
			emptyMeta := make(map[string]string, len(services.AllowedAttributeNames))
			for key := range services.AllowedAttributeNames {
				emptyMeta[key] = ""
			}
			require.True(t, matchesAttrs(sel, emptyMeta, map[string]string{"team": ""}, map[string]string{"owner": ""}))
			require.True(t, matchesAttrs(sel, fullMeta, map[string]string{"team": "x"}, map[string]string{"owner": "\xff"}))
		}
	})

	t.Run("regex conversion preserves unset glob entries without synthesizing exe path", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		cfg.Exec = services.NewRegexp("^/srv/api$")
		cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
			{
				Metadata:       allUnsetGlobs(),
				PodLabels:      map[string]*services.GlobAttr{"team": {}},
				PodAnnotations: map[string]*services.GlobAttr{"owner": {}},
			},
		}
		cfg.Discovery.DefaultExcludeInstrument = services.GlobDefinitionCriteria{
			{
				Metadata: services.MetadataGlobMap{
					services.AttrNamespace: {},
				},
			},
		}

		require.NoError(t, ValidateMigratableGlobSelectors(&cfg))
		doc, rt := roundTrip(t, &cfg)
		rules := doc.Extensions.OBI.Capture.Rules
		require.Len(t, rules, 3)
		require.Empty(t, rules[0].Match.Process.ExePathRegex)
		require.Equal(t, "(?s)^(?:.*)$", rules[0].Match.Kubernetes.NamespaceRegex)
		require.Equal(t, "exclude-obi-and-collectors", rules[1].Name)

		require.Len(t, rt.Discovery.ExcludeServices, 2)
		sel := &rt.Discovery.ExcludeServices[0]
		require.False(t, sel.Path.IsSet())
		require.Len(t, sel.Metadata, len(services.AllowedAttributeNames))
		require.Len(t, sel.PodLabels, 1)
		require.Len(t, sel.PodAnnotations, 1)

		emptyMeta := make(map[string]string, len(services.AllowedAttributeNames))
		nonEmptyMeta := make(map[string]string, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			emptyMeta[key] = ""
			nonEmptyMeta[key] = "a\nb\xff"
		}
		require.False(t, matchesAttrs(sel, nil, map[string]string{"team": "x"}, map[string]string{"owner": "x"}))
		require.False(t, matchesAttrs(sel, nonEmptyMeta, nil, map[string]string{"owner": "x"}))
		require.False(t, matchesAttrs(sel, nonEmptyMeta, map[string]string{"team": "x"}, nil))
		require.True(t, matchesAttrs(sel, emptyMeta, map[string]string{"team": ""}, map[string]string{"owner": ""}))
		require.True(t, matchesAttrs(sel, nonEmptyMeta, map[string]string{"team": "x"}, map[string]string{"owner": "a\nb\xff"}))
	})

	t.Run("compiled empty glob stays distinct from unset entry in both modes", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name      string
			regexMode bool
		}{
			{name: "glob mode", regexMode: false},
			{name: "regex mode", regexMode: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				cfg := minimalSelectionConfig()
				if tc.regexMode {
					cfg.Exec = services.NewRegexp("^/srv/api$")
				} else {
					cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
						{
							Path: services.NewGlob("/srv/api*"),
							Metadata: services.MetadataGlobMap{
								services.AttrNamespace:      globPtr(""),
								services.AttrDeploymentName: {},
							},
							PodLabels: map[string]*services.GlobAttr{
								"empty_compiled": globPtr(""),
								"empty_unset":    {},
							},
							PodAnnotations: map[string]*services.GlobAttr{
								"empty_compiled": globPtr(""),
								"empty_unset":    {},
							},
						},
					}
				}
				cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
					{
						Path: services.NewGlob("/srv/api*"),
						Metadata: services.MetadataGlobMap{
							services.AttrNamespace:      globPtr(""),
							services.AttrDeploymentName: {},
						},
						PodLabels: map[string]*services.GlobAttr{
							"empty_compiled": globPtr(""),
							"empty_unset":    {},
						},
						PodAnnotations: map[string]*services.GlobAttr{
							"empty_compiled": globPtr(""),
							"empty_unset":    {},
						},
					},
				}

				require.NoError(t, ValidateMigratableGlobSelectors(&cfg))
				_, rt := roundTrip(t, &cfg)

				var selectors []services.Selector
				if tc.regexMode {
					require.Len(t, rt.Discovery.ExcludeServices, 1)
					selectors = []services.Selector{&rt.Discovery.ExcludeServices[0]}
				} else {
					require.Len(t, rt.Discovery.Instrument, 1)
					require.Len(t, rt.Discovery.ExcludeInstrument, 1)
					selectors = []services.Selector{&rt.Discovery.Instrument[0], &rt.Discovery.ExcludeInstrument[0]}
				}

				for _, sel := range selectors {
					baseMeta := map[string]string{
						services.AttrNamespace:      "",
						services.AttrDeploymentName: "",
					}
					baseLabels := map[string]string{"empty_compiled": "", "empty_unset": ""}
					baseAnnotations := map[string]string{"empty_compiled": "", "empty_unset": ""}

					require.True(t, matchesAttrs(sel, baseMeta, baseLabels, baseAnnotations))
					require.False(t, matchesAttrs(sel, map[string]string{services.AttrDeploymentName: ""}, baseLabels, baseAnnotations))
					require.False(t, matchesAttrs(sel, map[string]string{services.AttrNamespace: ""}, baseLabels, baseAnnotations))
					require.False(t, matchesAttrs(sel, baseMeta, map[string]string{"empty_unset": ""}, baseAnnotations))
					require.False(t, matchesAttrs(sel, baseMeta, map[string]string{"empty_compiled": ""}, baseAnnotations))
					require.False(t, matchesAttrs(sel, baseMeta, baseLabels, map[string]string{"empty_unset": ""}))
					require.False(t, matchesAttrs(sel, baseMeta, baseLabels, map[string]string{"empty_compiled": ""}))

					require.False(t, matchesAttrs(sel, map[string]string{services.AttrNamespace: "x", services.AttrDeploymentName: ""}, baseLabels, baseAnnotations))
					require.True(t, matchesAttrs(sel, map[string]string{services.AttrNamespace: "", services.AttrDeploymentName: "x"}, baseLabels, baseAnnotations))
					require.False(t, matchesAttrs(sel, baseMeta, map[string]string{"empty_compiled": "x", "empty_unset": ""}, baseAnnotations))
					require.True(t, matchesAttrs(sel, baseMeta, map[string]string{"empty_compiled": "", "empty_unset": "x"}, baseAnnotations))
					require.False(t, matchesAttrs(sel, baseMeta, baseLabels, map[string]string{"empty_compiled": "x", "empty_unset": ""}))
					require.True(t, matchesAttrs(sel, baseMeta, baseLabels, map[string]string{"empty_compiled": "", "empty_unset": "x"}))
				}
			})
		}
	})

	t.Run("regex selector preserves unset and compiled empty k8s map entries", func(t *testing.T) {
		t.Parallel()

		cfg := minimalSelectionConfig()
		cfg.Discovery.Services = services.RegexDefinitionCriteria{
			{
				Path:           services.NewRegexp("^/srv/api$"),
				Metadata:       allUnsetRegexes(),
				PodLabels:      map[string]*services.RegexpAttr{"team": {}},
				PodAnnotations: map[string]*services.RegexpAttr{"owner": {}},
			},
		}
		cfg.Discovery.ExcludeServices = services.RegexDefinitionCriteria{
			{
				Path:           services.RegexpAttr{},
				Metadata:       allCompiledEmptyRegexes(),
				PodLabels:      map[string]*services.RegexpAttr{"team": regexPtr("")},
				PodAnnotations: map[string]*services.RegexpAttr{"owner": regexPtr("")},
			},
		}
		cfg.Discovery.DefaultExcludeServices = services.RegexDefinitionCriteria{
			{
				Metadata: services.MetadataRegexMap{
					services.AttrNamespace: {},
				},
			},
		}

		doc, rt := roundTrip(t, &cfg)
		require.Len(t, doc.Extensions.OBI.Capture.Rules, 3)
		require.Equal(t, ".*", doc.Extensions.OBI.Capture.Rules[0].Match.Kubernetes.NamespaceRegex)
		require.Empty(t, doc.Extensions.OBI.Capture.Rules[0].Match.Process.ExePathRegex)
		require.Equal(t, "exclude-obi-and-collectors", doc.Extensions.OBI.Capture.Rules[1].Name)

		require.Len(t, rt.Discovery.Services, 1)
		require.Len(t, rt.Discovery.ExcludeServices, 2)
		require.False(t, rt.Discovery.ExcludeServices[0].Path.IsSet())

		emptyMeta := make(map[string]string, len(services.AllowedAttributeNames))
		nonEmptyMeta := make(map[string]string, len(services.AllowedAttributeNames))
		for key := range services.AllowedAttributeNames {
			emptyMeta[key] = ""
			nonEmptyMeta[key] = "a\nb\xff"
		}
		for _, sel := range []*services.RegexSelector{&rt.Discovery.Services[0], &rt.Discovery.ExcludeServices[0]} {
			require.Len(t, sel.Metadata, len(services.AllowedAttributeNames))
			require.Len(t, sel.PodLabels, 1)
			require.Len(t, sel.PodAnnotations, 1)
			require.False(t, matchesAttrs(sel, nil, map[string]string{"team": "x"}, map[string]string{"owner": "x"}))
			require.False(t, matchesAttrs(sel, nonEmptyMeta, nil, map[string]string{"owner": "x"}))
			require.False(t, matchesAttrs(sel, nonEmptyMeta, map[string]string{"team": "x"}, nil))
			require.True(t, matchesAttrs(sel, emptyMeta, map[string]string{"team": ""}, map[string]string{"owner": ""}))
			require.True(t, matchesAttrs(sel, nonEmptyMeta, map[string]string{"team": "x"}, map[string]string{"owner": "a\nb\xff"}))
		}
	})
}

func TestRuntimeToV2PreservesEscapedCommaGlob(t *testing.T) {
	t.Parallel()

	t.Run("globList keeps raw pattern when alternative contains brace or special chars", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			raw  string
			want []string
		}{
			{raw: `{a\,b,c}`, want: []string{`{a\,b,c}`}},
			{raw: `{a\,,b}`, want: []string{`{a\,,b}`}},
			{raw: `{a\,b}`, want: []string{`{a\,b}`}},
			{raw: `{a\\,b,c}`, want: []string{`{a\\,b,c}`}},
			{raw: `{a,b\}c}`, want: []string{`{a,b\}c}`}},
			{raw: `{a,b\{c}`, want: []string{`{a,b\{c}`}},
			{raw: `{a,b}`, want: []string{"a", "b"}},
			{raw: `{a,b!c,d-e}`, want: []string{"a", "b!c", "d-e"}},
		} {
			require.Equal(t, tc.want, globList(services.NewGlob(tc.raw)), tc.raw)
		}
	})

	roleCases := []struct {
		value string
		want  bool
	}{
		{value: "a", want: false},
		{value: "b", want: false},
		{value: "a,b", want: true},
		{value: "c", want: true},
		{value: "x", want: false},
		{value: "", want: false},
	}

	for _, tc := range []struct {
		name      string
		regexMode bool
	}{
		{name: "glob mode", regexMode: false},
		{name: "regex mode", regexMode: true},
	} {
		t.Run("pod annotation round trip/"+tc.name, func(t *testing.T) {
			t.Parallel()

			const pattern = `{a\,b,c}`
			cfg := minimalSelectionConfig()
			if tc.regexMode {
				cfg.Exec = services.NewRegexp("^/srv/api$")
			} else {
				cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
					{Path: services.NewGlob("/srv/*")},
				}
			}
			cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
				{
					Path:           services.NewGlob("/srv/*"),
					PodAnnotations: map[string]*services.GlobAttr{"role": globPtr(pattern)},
				},
			}

			require.NoError(t, ValidateMigratableGlobSelectors(&cfg))
			doc, _ := RuntimeToV2(&cfg)
			require.Len(t, doc.Extensions.OBI.Capture.Rules, 2)
			excludeRule := doc.Extensions.OBI.Capture.Rules[0]
			require.Equal(t, schema.CaptureActionExclude, excludeRule.Action)
			if tc.regexMode {
				require.Equal(t, "(?s)^(?:(?:a,b|c))$", excludeRule.Match.Kubernetes.PodAnnotationsRegex["role"])
				require.Empty(t, excludeRule.Match.Kubernetes.PodAnnotations)
			} else {
				require.Equal(t, []string{pattern}, excludeRule.Match.Kubernetes.PodAnnotations["role"])
				require.Empty(t, excludeRule.Match.Kubernetes.PodAnnotationsRegex)
			}

			raw, err := yaml.Marshal(doc)
			require.NoError(t, err)
			parsedDoc, _, err := schema.ParseStandaloneYAML(raw)
			require.NoError(t, err)
			rt, err := DocumentToRuntime(parsedDoc)
			require.NoError(t, err)

			origSel := &cfg.Discovery.ExcludeInstrument[0]
			var migratedSel services.Selector
			if tc.regexMode {
				require.Len(t, rt.Discovery.ExcludeServices, 1)
				migratedSel = &rt.Discovery.ExcludeServices[0]
			} else {
				require.Len(t, rt.Discovery.ExcludeInstrument, 1)
				migratedSel = &rt.Discovery.ExcludeInstrument[0]
			}

			origMatcher := origSel.PodAnnotations["role"]
			var migratedMatcher interface{ MatchString(string) bool }
			for key, matcher := range migratedSel.RangePodAnnotations() {
				require.Equal(t, "role", key)
				migratedMatcher = matcher
			}
			require.NotNil(t, migratedMatcher)

			for _, rc := range roleCases {
				require.Equal(t, rc.want, origMatcher.MatchString(rc.value), "orig role=%q", rc.value)
				require.Equal(t, rc.want, migratedMatcher.MatchString(rc.value), "migrated role=%q", rc.value)
			}
		})
	}
}
