// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/compiler"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/match"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax/ast"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/filter"
	"go.opentelemetry.io/obi/pkg/obi"
)

func httpRoutes(cfg *obi.Config) schema.HTTPRoutes {
	out := schema.HTTPRoutes{
		Discovery: schema.HTTPRouteDiscovery{
			Timeout:           schema.Duration(cfg.Discovery.RouteHarvesterTimeout),
			DisabledLanguages: cfg.Discovery.DisabledRouteHarvesters,
			Java: schema.HTTPRouteJavaDiscovery{
				Delay: schema.Duration(cfg.Discovery.RouteHarvestConfig.JavaHarvestDelay),
			},
		},
	}
	if cfg.Routes == nil || cfg.Routes.DirectionalRuleOnly {
		return out
	}

	policies := cfg.Routes.DirectionalPolicies()
	if cfg.Routes.HasIncomingPolicy() {
		out.Incoming = httpRoutePolicy(policies.Incoming)
	}
	if cfg.Routes.HasOutgoingPolicy() {
		out.Outgoing = httpRoutePolicy(policies.Outgoing)
	}
	return out
}

func httpRoutePolicy(policy services.RoutePolicy) *schema.HTTPRoutePolicy {
	unmatched := policy.Unmatch
	if unmatched == "" {
		unmatched = services.UnmatchWildcard
	}
	patterns := cloneStrings(policy.Patterns)
	ignoredPatterns := cloneStrings(policy.IgnorePatterns)
	ignoreMode := policy.IgnoredEvents
	if ignoreMode == "" {
		ignoreMode = services.IgnoreDefault
	}
	wildcardChar := policy.WildcardChar
	if wildcardChar == "" {
		wildcardChar = "*"
	}
	maxPathSegmentCardinality := policy.MaxPathSegmentCardinality
	return &schema.HTTPRoutePolicy{
		Unmatched:                 &unmatched,
		Patterns:                  &patterns,
		IgnoredPatterns:           &ignoredPatterns,
		IgnoreMode:                &ignoreMode,
		WildcardChar:              &wildcardChar,
		MaxPathSegmentCardinality: &maxPathSegmentCardinality,
	}
}

const (
	payloadExtractorGraphQL          = "graphql"
	payloadExtractorElasticsearch    = "elasticsearch"
	payloadExtractorAWSS3            = "aws_s3"
	payloadExtractorAWSSQS           = "aws_sqs"
	payloadExtractorAWSSNS           = "aws_sns"
	payloadExtractorSQLPP            = "sqlpp"
	payloadExtractorOpenAI           = "openai"
	payloadExtractorAnthropic        = "anthropic"
	payloadExtractorGemini           = "gemini"
	payloadExtractorQwen             = "qwen"
	payloadExtractorBedrock          = "bedrock"
	payloadExtractorMCP              = "mcp"
	payloadExtractorEmbedding        = "embedding"
	payloadExtractorRerank           = "rerank"
	payloadExtractorRetrieval        = "retrieval"
	payloadExtractorOllama           = "ollama"
	payloadExtractorCohere           = "cohere"
	payloadExtractorOpenAICompatible = "openai_compatible"
	payloadExtractorJSONRPC          = "jsonrpc"
	payloadExtractorEnrichment       = "enrichment"

	payloadExtractorAll      = "all"
	payloadExtractorWildcard = "*"
	payloadExtractorGenAI    = "genai"
	payloadExtractorDatabase = "database"
	payloadExtractorAWS      = "aws"
)

var payloadExtractorAWSMembers = []string{
	payloadExtractorAWSS3,
	payloadExtractorAWSSQS,
	payloadExtractorAWSSNS,
}

var payloadExtractorDatabaseMembers = []string{
	payloadExtractorElasticsearch,
	payloadExtractorSQLPP,
}

var payloadExtractorGenAIMembers = []string{
	payloadExtractorOpenAI,
	payloadExtractorAnthropic,
	payloadExtractorGemini,
	payloadExtractorQwen,
	payloadExtractorBedrock,
	payloadExtractorMCP,
	payloadExtractorEmbedding,
	payloadExtractorRerank,
	payloadExtractorRetrieval,
	payloadExtractorOllama,
	payloadExtractorCohere,
	payloadExtractorOpenAICompatible,
}

var payloadExtractorAllMembers = slices.Concat(
	[]string{payloadExtractorGraphQL, payloadExtractorJSONRPC},
	payloadExtractorDatabaseMembers,
	payloadExtractorAWSMembers,
	payloadExtractorGenAIMembers,
)

var payloadExtractorGroups = map[string][]string{
	payloadExtractorAll:      payloadExtractorAllMembers,
	payloadExtractorWildcard: payloadExtractorAllMembers,
	payloadExtractorGenAI:    payloadExtractorGenAIMembers,
	payloadExtractorDatabase: payloadExtractorDatabaseMembers,
	payloadExtractorAWS:      payloadExtractorAWSMembers,
}

func payloadExtraction(cfg *obi.Config) schema.PayloadExtraction {
	http := cfg.EBPF.PayloadExtraction.HTTP
	enabled := []string{}
	if http.GraphQL.Enabled {
		enabled = append(enabled, payloadExtractorGraphQL)
	}
	if http.Elasticsearch.Enabled {
		enabled = append(enabled, payloadExtractorElasticsearch)
	}
	if http.AWS.S3Enabled() {
		enabled = append(enabled, payloadExtractorAWSS3)
	}
	if http.AWS.SQSEnabled() {
		enabled = append(enabled, payloadExtractorAWSSQS)
	}
	if http.AWS.SNSEnabled() {
		enabled = append(enabled, payloadExtractorAWSSNS)
	}
	if http.SQLPP.Enabled {
		enabled = append(enabled, payloadExtractorSQLPP)
	}
	if http.GenAI.OpenAI.Enabled {
		enabled = append(enabled, payloadExtractorOpenAI)
	}
	if http.GenAI.Anthropic.Enabled {
		enabled = append(enabled, payloadExtractorAnthropic)
	}
	if http.GenAI.Gemini.Enabled {
		enabled = append(enabled, payloadExtractorGemini)
	}
	if http.GenAI.Qwen.Enabled {
		enabled = append(enabled, payloadExtractorQwen)
	}
	if http.GenAI.Bedrock.Enabled {
		enabled = append(enabled, payloadExtractorBedrock)
	}
	if http.GenAI.MCP.Enabled {
		enabled = append(enabled, payloadExtractorMCP)
	}
	if http.GenAI.Embedding.Enabled {
		enabled = append(enabled, payloadExtractorEmbedding)
	}
	if http.GenAI.Rerank.Enabled {
		enabled = append(enabled, payloadExtractorRerank)
	}
	if http.GenAI.Retrieval.Enabled {
		enabled = append(enabled, payloadExtractorRetrieval)
	}
	if http.GenAI.Ollama.Enabled {
		enabled = append(enabled, payloadExtractorOllama)
	}
	if http.GenAI.Cohere.Enabled {
		enabled = append(enabled, payloadExtractorCohere)
	}
	if http.GenAI.OpenAICompatible.Enabled {
		enabled = append(enabled, payloadExtractorOpenAICompatible)
	}
	if http.JSONRPC.Enabled {
		enabled = append(enabled, payloadExtractorJSONRPC)
	}
	if http.Enrichment.Enabled {
		enabled = append(enabled, payloadExtractorEnrichment)
	}

	return schema.PayloadExtraction{
		Enabled: enabled,
		SQLPP: schema.SQLPPPayload{
			EndpointPatterns:            http.SQLPP.EndpointPatterns,
			PreparedStatementsCacheSize: http.SQLPP.PreparedStatementsCacheSize,
		},
		OpenAICompatible: schema.OpenAICompatiblePayload{
			Gateways: http.GenAI.OpenAICompatible.Gateways,
		},
		Enrichment: httpEnrichment(cfg),
	}
}

func httpEnrichment(cfg *obi.Config) schema.HTTPEnrichment {
	enrichment := cfg.EBPF.PayloadExtraction.HTTP.Enrichment
	return schema.HTTPEnrichment{
		Policy: schema.HTTPEnrichmentPolicy{
			DefaultAction: schema.HTTPEnrichmentDefaultAction{
				Headers: enrichment.Policy.DefaultAction.Headers,
				Body:    enrichment.Policy.DefaultAction.Body,
			},
			DefaultObfuscationString: enrichment.Policy.DefaultObfuscationString,
		},
		Rules: enrichment.Rules,
	}
}

func signalFilters(in filter.AttributeFamilyConfig) schema.SignalFilters {
	return schema.SignalFilters{
		Traces:  filterMap(in),
		Metrics: filterMap(in),
	}
}

func applicationSignalFilters(
	filters filter.AttributesConfig,
	instrumentation instrumentations.Instrumentation,
) schema.SignalFilters {
	scoped, ok := filters.ApplicationByInstrumentation[instrumentation]
	if !ok {
		return signalFilters(filters.Application)
	}
	return schema.SignalFilters{
		Traces:  filterMap(scoped.Traces),
		Metrics: filterMap(scoped.Metrics),
	}
}

func filterMap(in filter.AttributeFamilyConfig) schema.AttributeFilters {
	out := schema.AttributeFilters{}
	for key, def := range in {
		entry := schema.AttributeFilter{}
		if def.Match != "" {
			entry.Match = def.Match
		}
		if def.NotMatch != "" {
			entry.NotMatch = def.NotMatch
		}
		if def.Equals != nil {
			entry.Equals = def.Equals
		}
		if def.NotEquals != nil {
			entry.NotEquals = def.NotEquals
		}
		if def.GreaterEquals != nil {
			entry.GreaterEquals = def.GreaterEquals
		}
		if def.GreaterThan != nil {
			entry.GreaterThan = def.GreaterThan
		}
		if def.LessEquals != nil {
			entry.LessEquals = def.LessEquals
		}
		if def.LessThan != nil {
			entry.LessThan = def.LessThan
		}
		out[key] = entry
	}
	return out
}

func networkFlowEnrichment(cfg *obi.Config) schema.NetworkEnrichment {
	return schema.NetworkEnrichment{
		GeoIP: schema.GeoIPEnrichment{
			IPInfo: schema.Path{
				Path: cfg.NetworkFlows.GeoIP.IPInfo.Path,
			},
			MaxMind: schema.MaxMind{
				CountryPath: cfg.NetworkFlows.GeoIP.MaxMindInfo.CountryPath,
				ASNPath:     cfg.NetworkFlows.GeoIP.MaxMindInfo.ASNPath,
			},
			Cache: schema.Cache{
				Size: cfg.NetworkFlows.GeoIP.CacheLen,
				TTL:  schema.Duration(cfg.NetworkFlows.GeoIP.CacheTTL),
			},
		},
		ReverseDNS: schema.ReverseDNSEnrichment{
			Mode: schema.ReverseDNSMode(cfg.NetworkFlows.ReverseDNS.Type),
			Cache: schema.Cache{
				Size: cfg.NetworkFlows.ReverseDNS.CacheLen,
				TTL:  schema.Duration(cfg.NetworkFlows.ReverseDNS.CacheTTL),
			},
		},
	}
}

func statsEnrichment(cfg *obi.Config) schema.NetworkEnrichment {
	return schema.NetworkEnrichment{
		GeoIP: schema.GeoIPEnrichment{
			IPInfo: schema.Path{
				Path: cfg.Stats.GeoIP.IPInfo.Path,
			},
			MaxMind: schema.MaxMind{
				CountryPath: cfg.Stats.GeoIP.MaxMindInfo.CountryPath,
				ASNPath:     cfg.Stats.GeoIP.MaxMindInfo.ASNPath,
			},
			Cache: schema.Cache{
				Size: cfg.Stats.GeoIP.CacheLen,
				TTL:  schema.Duration(cfg.Stats.GeoIP.CacheTTL),
			},
		},
		ReverseDNS: schema.ReverseDNSEnrichment{
			Mode: schema.ReverseDNSMode(cfg.Stats.ReverseDNS.Type),
			Cache: schema.Cache{
				Size: cfg.Stats.ReverseDNS.CacheLen,
				TTL:  schema.Duration(cfg.Stats.ReverseDNS.CacheTTL),
			},
		},
	}
}

func rulesFromRuntime(cfg *obi.Config) []schema.Rule {
	rules := []schema.Rule{}
	findingCriteria := discover.FindingCriteria(cfg)
	deprecatedServiceSelection := discover.OnlyDefinesDeprecatedServiceSelection(cfg)
	regexSelection := deprecatedServiceSelection || selectorsUseRegex(findingCriteria)
	if deprecatedServiceSelection {
		rules = appendSelectorRules(rules, schema.CaptureActionExclude, discover.RegexAsSelector(cfg.Discovery.ExcludeServices), nil, true)
		rules = appendSelectorRules(rules, schema.CaptureActionExclude, discover.RegexAsSelector(cfg.Discovery.DefaultExcludeServices), defaultExcludeRule, true)
	} else {
		rules = appendSelectorRules(rules, schema.CaptureActionExclude, discover.GlobsAsSelector(cfg.Discovery.ExcludeInstrument), nil, regexSelection)
		rules = appendSelectorRules(rules, schema.CaptureActionExclude, discover.GlobsAsSelector(cfg.Discovery.DefaultExcludeInstrument), defaultExcludeRule, regexSelection)
	}

	if cfg.Discovery.ExcludeOTelInstrumentedServices {
		rules = append(rules, schema.Rule{
			Action:      schema.CaptureActionExclude,
			Name:        "exclude-otlp-exporters",
			Description: "Exclude services that already export OTLP to prevent duplicate telemetry pipelines.",
			Match: schema.RuleMatch{
				Process: schema.RuleProcessMatch{
					ExportsOTLP: &schema.RuleExportsOTLP{
						Port:     cfg.Discovery.DefaultOtlpGRPCPort,
						Protocol: "protobuf",
					},
				},
			},
		})
	}

	includeCriteria := slices.Clone(findingCriteria)
	slices.Reverse(includeCriteria)
	rules = appendSelectorRules(rules, schema.CaptureActionInclude, includeCriteria, nil, regexSelection)

	return rules
}

func selectorsUseRegex(selectors []services.Selector) bool {
	for _, selector := range selectors {
		if ruleUsesRegex(selectorMatch(selector)) {
			return true
		}
	}
	return false
}

type defaultRuleFunc func(int, schema.RuleMatch) (string, string)

func appendSelectorRules(
	rules []schema.Rule,
	action schema.CaptureAction,
	selectors []services.Selector,
	defaultRule defaultRuleFunc,
	regexFamily bool,
) []schema.Rule {
	for i, selector := range selectors {
		match := selectorMatch(selector)
		if regexFamily && ruleUsesGlob(match) {
			converted, err := globRuleMatchAsRegex(match)
			if err != nil {
				// Leave the rule in glob form so V2ToRuntime rejects mixed
				// selector families instead of silently changing matching.
				rule := schema.Rule{Action: action, Match: match}
				if defaultRule != nil {
					rule.Name, rule.Description = defaultRule(i, match)
				}
				rule.Refine = selectorRefinement(action, selector)
				rules = append(rules, rule)
				continue
			}
			match = converted
		}
		if regexFamily && !ruleMatchEmpty(match) && !ruleUsesRegex(match) {
			match.Process.ExePathRegex = ".*"
		}
		if ruleMatchEmpty(match) {
			continue
		}

		rule := schema.Rule{
			Action: action,
			Match:  match,
		}
		if defaultRule != nil {
			rule.Name, rule.Description = defaultRule(i, match)
		}
		rule.Refine = selectorRefinement(action, selector)
		rules = append(rules, rule)
	}
	return rules
}

// ValidateMigratableGlobSelectors checks that every glob selector that
// RuntimeToV2 must convert to a regular expression preserves legacy glob
// matching semantics.
func ValidateMigratableGlobSelectors(cfg *obi.Config) error {
	if cfg == nil || discover.OnlyDefinesDeprecatedServiceSelection(cfg) {
		return nil
	}
	if !selectorsUseRegex(discover.FindingCriteria(cfg)) {
		return nil
	}
	if err := validateGlobCriteria("discovery.exclude_instrument", cfg.Discovery.ExcludeInstrument); err != nil {
		return err
	}
	return validateGlobCriteria("discovery.default_exclude_instrument", cfg.Discovery.DefaultExcludeInstrument)
}

func validateGlobCriteria(prefix string, criteria services.GlobDefinitionCriteria) error {
	for i := range criteria {
		selectorPath := fmt.Sprintf("%s[%d]", prefix, i)
		selector := &criteria[i]
		if selector.Languages.IsSet() {
			if _, err := globPatternsRegex(globList(selector.Languages)); err != nil {
				return fmt.Errorf("%s.languages: %w", selectorPath, err)
			}
		}
		if selector.CmdArgs.IsSet() {
			if _, err := globPatternsRegex(globList(selector.CmdArgs)); err != nil {
				return fmt.Errorf("%s.cmd_args: %w", selectorPath, err)
			}
		}
		if selector.Path.IsSet() {
			if _, err := globPatternsRegex(globList(selector.Path)); err != nil {
				return fmt.Errorf("%s.exe_path: %w", selectorPath, err)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(selector.Metadata)) {
			value := selector.Metadata[key]
			if value == nil {
				continue
			}
			if _, err := globPatternsRegex(globMapPatterns(value)); err != nil {
				return fmt.Errorf("%s.%s: %w", selectorPath, key, err)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(selector.PodLabels)) {
			value := selector.PodLabels[key]
			if value == nil {
				continue
			}
			if _, err := globPatternsRegex(globMapPatterns(value)); err != nil {
				return fmt.Errorf("%s.k8s_pod_labels.%s: %w", selectorPath, key, err)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(selector.PodAnnotations)) {
			value := selector.PodAnnotations[key]
			if value == nil {
				continue
			}
			if _, err := globPatternsRegex(globMapPatterns(value)); err != nil {
				return fmt.Errorf("%s.k8s_pod_annotations.%s: %w", selectorPath, key, err)
			}
		}
	}
	return nil
}

func selectorMatch(selector services.Selector) schema.RuleMatch {
	switch selector := selector.(type) {
	case *services.GlobAttributes:
		return globSelectorMatch(selector)
	case *services.RegexSelector:
		return regexSelectorMatch(selector)
	default:
		return schema.RuleMatch{}
	}
}

func globSelectorMatch(selector *services.GlobAttributes) schema.RuleMatch {
	match := schema.RuleMatch{}

	if selector.OpenPorts.Len() > 0 {
		match.Process.OpenPorts = &selector.OpenPorts
	}
	if len(selector.PIDs) > 0 {
		match.Process.TargetPIDs = selector.PIDs
	}
	if selector.Languages.IsSet() {
		match.Process.LanguageGlob = globList(selector.Languages)
	}
	if selector.CmdArgs.IsSet() {
		match.Process.CmdArgsGlob = globList(selector.CmdArgs)
	}
	if selector.Path.IsSet() {
		match.Process.ExePathGlob = globList(selector.Path)
	}
	if selector.ContainersOnly {
		match.Process.ContainersOnly = true
	}

	if namespace := selector.Metadata[services.AttrNamespace]; namespace != nil {
		match.Kubernetes.NamespaceGlob = globMapPatterns(namespace)
	}
	if metadata := globMetadataMap(selector.Metadata); len(metadata) > 0 {
		match.Kubernetes.MetadataGlob = metadata
	}
	if labels := globMap(selector.PodLabels); len(labels) > 0 {
		match.Kubernetes.PodLabels = labels
	}
	if annotations := globMap(selector.PodAnnotations); len(annotations) > 0 {
		match.Kubernetes.PodAnnotations = annotations
	}
	return match
}

func regexSelectorMatch(selector *services.RegexSelector) schema.RuleMatch {
	match := schema.RuleMatch{}

	if selector.OpenPorts.Len() > 0 {
		match.Process.OpenPorts = &selector.OpenPorts
	}
	if len(selector.PIDs) > 0 {
		match.Process.TargetPIDs = selector.PIDs
	}
	if selector.Languages.IsSet() {
		match.Process.LanguageRegex = regexString(selector.Languages)
	}
	if selector.CmdArgs.IsSet() {
		match.Process.CmdArgsRegex = regexString(selector.CmdArgs)
	}
	switch {
	case selector.Path.IsSet():
		match.Process.ExePathRegex = regexString(selector.Path)
	case selector.PathRegexp.IsSet():
		match.Process.ExePathRegex = regexString(selector.PathRegexp)
	}
	if selector.ContainersOnly {
		match.Process.ContainersOnly = true
	}

	if namespace := selector.Metadata[services.AttrNamespace]; namespace != nil {
		match.Kubernetes.NamespaceRegex = regexMapPattern(namespace)
	}
	if metadata := regexMetadataMap(selector.Metadata); len(metadata) > 0 {
		match.Kubernetes.MetadataRegex = metadata
	}
	if labels := regexMap(selector.PodLabels); len(labels) > 0 {
		match.Kubernetes.PodLabelsRegex = labels
	}
	if annotations := regexMap(selector.PodAnnotations); len(annotations) > 0 {
		match.Kubernetes.PodAnnotationsRegex = annotations
	}
	return match
}

func selectorRefinement(action schema.CaptureAction, selector services.Selector) schema.RuleRefinement {
	refine := schema.RuleRefinement{}
	if action != schema.CaptureActionInclude {
		return refine
	}
	if exports := exportModeRefinement(selector.GetExportModes()); exports != nil {
		refine.Exports = exports
	}
	if routes := selector.GetRoutesConfig(); routes != nil &&
		(routes.PolicyOverrides != nil || len(routes.Incoming) > 0 || len(routes.Outgoing) > 0) {
		refinementRoutes := schema.HTTPRefinementRoutes{}
		if routes.PolicyOverrides != nil {
			refinementRoutes.Incoming = httpRoutePolicyOverride(routes.PolicyOverrides.Incoming)
			refinementRoutes.Outgoing = httpRoutePolicyOverride(routes.PolicyOverrides.Outgoing)
		} else {
			if len(routes.Incoming) > 0 {
				patterns := cloneStrings(routes.Incoming)
				refinementRoutes.Incoming = &schema.HTTPRoutePolicy{Patterns: &patterns}
			}
			if len(routes.Outgoing) > 0 {
				patterns := cloneStrings(routes.Outgoing)
				refinementRoutes.Outgoing = &schema.HTTPRoutePolicy{Patterns: &patterns}
			}
		}
		refine.HTTP = &schema.HTTPRefinement{
			Routes: refinementRoutes,
		}
	}
	return refine
}

func httpRoutePolicyOverride(policy *services.RoutePolicyOverride) *schema.HTTPRoutePolicy {
	if policy == nil {
		return nil
	}
	return &schema.HTTPRoutePolicy{
		Unmatched:                 cloneValue(policy.Unmatch),
		Patterns:                  cloneStringsPointer(policy.Patterns),
		IgnoredPatterns:           cloneStringsPointer(policy.IgnorePatterns),
		IgnoreMode:                cloneValue(policy.IgnoredEvents),
		WildcardChar:              cloneValue(policy.WildcardChar),
		MaxPathSegmentCardinality: cloneValue(policy.MaxPathSegmentCardinality),
	}
}

func exportModeRefinement(modes services.ExportModes) *schema.ExportModeRefinement {
	if modes == services.ExportModeUnset {
		return nil
	}
	return &schema.ExportModeRefinement{
		Logs:    modes.CanExportLogs(),
		Traces:  modes.CanExportTraces(),
		Metrics: modes.CanExportMetrics(),
	}
}

func defaultExcludeRule(index int, match schema.RuleMatch) (string, string) {
	if index == 0 {
		return "exclude-obi-and-collectors",
			"Exclude OBI and collector binaries to avoid self-instrumentation and collector recursion."
	}
	if index == 1 {
		return "exclude-system-namespaces",
			"Exclude common platform/system Kubernetes namespaces from instrumentation by default."
	}
	if !ruleKubernetesMatchEmpty(match.Kubernetes) {
		return "exclude-system-namespaces",
			"Exclude common platform/system Kubernetes namespaces from instrumentation by default."
	}
	return "exclude-obi-and-collectors",
		"Exclude OBI and collector binaries to avoid self-instrumentation and collector recursion."
}

func ruleMatchEmpty(match schema.RuleMatch) bool {
	return ruleProcessMatchEmpty(match.Process) && ruleKubernetesMatchEmpty(match.Kubernetes)
}

func ruleProcessMatchEmpty(match schema.RuleProcessMatch) bool {
	return match.OpenPorts == nil &&
		len(match.TargetPIDs) == 0 &&
		len(match.LanguageGlob) == 0 &&
		match.LanguageRegex == "" &&
		len(match.CmdArgsGlob) == 0 &&
		match.CmdArgsRegex == "" &&
		len(match.ExePathGlob) == 0 &&
		match.ExePathRegex == "" &&
		!match.ContainersOnly &&
		match.ExportsOTLP == nil
}

func ruleKubernetesMatchEmpty(match schema.RuleKubernetesMatch) bool {
	return len(match.NamespaceGlob) == 0 &&
		match.NamespaceRegex == "" &&
		len(match.MetadataGlob) == 0 &&
		len(match.MetadataRegex) == 0 &&
		len(match.PodLabels) == 0 &&
		len(match.PodLabelsRegex) == 0 &&
		len(match.PodAnnotations) == 0 &&
		len(match.PodAnnotationsRegex) == 0
}

func globMap(values map[string]*services.GlobAttr) map[string][]string {
	out := make(map[string][]string, len(values))
	for key, value := range values {
		if value == nil {
			continue
		}
		out[key] = globMapPatterns(value)
	}
	return out
}

func globMetadataMap(values services.MetadataGlobMap) map[string][]string {
	out := make(map[string][]string, len(values))
	for key, value := range values {
		if key == services.AttrNamespace || value == nil {
			continue
		}
		out[key] = globMapPatterns(value)
	}
	return out
}

func globMapPatterns(value *services.GlobAttr) []string {
	if !value.IsSet() {
		return []string{"*"}
	}
	return globList(*value)
}

func globList(value services.GlobAttr) []string {
	if !value.IsSet() {
		return nil
	}
	raw := globString(value)
	if raw == "" {
		return []string{""}
	}
	tree, err := syntax.Parse(raw)
	if err != nil || len(tree.Children) != 1 || tree.Children[0].Kind != ast.KindAnyOf {
		return []string{raw}
	}

	alternatives := make([]string, 0, len(tree.Children[0].Children))
	for _, alternative := range tree.Children[0].Children {
		if alternative.Kind != ast.KindPattern || len(alternative.Children) != 1 || alternative.Children[0].Kind != ast.KindText {
			return []string{raw}
		}
		text := alternative.Children[0].Value.(ast.Text).Text
		for i := 0; i < len(text); i++ {
			if text[i] == ',' || syntax.Special(text[i]) {
				return []string{raw}
			}
		}
		alternatives = append(alternatives, text)
	}
	return alternatives
}

func globRuleMatchAsRegex(ruleMatch schema.RuleMatch) (schema.RuleMatch, error) {
	out := ruleMatch
	var err error
	if out.Process.LanguageRegex, err = globPatternsRegex(out.Process.LanguageGlob); err != nil {
		return ruleMatch, err
	}
	out.Process.LanguageGlob = nil
	if out.Process.CmdArgsRegex, err = globPatternsRegex(out.Process.CmdArgsGlob); err != nil {
		return ruleMatch, err
	}
	out.Process.CmdArgsGlob = nil
	if out.Process.ExePathRegex, err = globPatternsRegex(out.Process.ExePathGlob); err != nil {
		return ruleMatch, err
	}
	out.Process.ExePathGlob = nil

	if out.Kubernetes.NamespaceRegex, err = globPatternsRegex(out.Kubernetes.NamespaceGlob); err != nil {
		return ruleMatch, err
	}
	out.Kubernetes.NamespaceGlob = nil
	if out.Kubernetes.MetadataRegex, err = globPatternMapRegex(out.Kubernetes.MetadataGlob); err != nil {
		return ruleMatch, err
	}
	out.Kubernetes.MetadataGlob = nil
	if out.Kubernetes.PodLabelsRegex, err = globPatternMapRegex(out.Kubernetes.PodLabels); err != nil {
		return ruleMatch, err
	}
	out.Kubernetes.PodLabels = nil
	if out.Kubernetes.PodAnnotationsRegex, err = globPatternMapRegex(out.Kubernetes.PodAnnotations); err != nil {
		return ruleMatch, err
	}
	out.Kubernetes.PodAnnotations = nil

	return out, nil
}

func globPatternMapRegex(patterns map[string][]string) (map[string]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}

	out := make(map[string]string, len(patterns))
	for _, key := range slices.Sorted(maps.Keys(patterns)) {
		expr, err := globPatternsRegex(patterns[key])
		if err != nil {
			return nil, err
		}
		out[key] = expr
	}
	return out, nil
}

type globRegexContext uint8

const (
	globCtxTop globRegexContext = iota
	globCtxRowInner
	globCtxTopRowLast
	globCtxBTreeNoRight
	globCtxBTreeNoRightRowLast
	globCtxBTreeSuperRight
	globCtxBTreeSuperRightRowLast
	globCtxIndexOtherRight
)

// globPatternsRegex preserves legacyglob matching semantics across arbitrary
// byte strings, including malformed UTF-8 bytes, by rejecting patterns whose
// compiled legacy matcher depends on byte/rune-length mismatches or
// utf8.RuneLen(utf8.RuneError).
func globPatternsRegex(patterns []string) (string, error) {
	if len(patterns) == 0 {
		return "", nil
	}

	converted := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		tree, err := syntax.Parse(pattern)
		if err != nil {
			return "", fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
		}
		compiled, err := compiler.Compile(tree, nil)
		if err != nil {
			return "", fmt.Errorf("glob pattern %q could not be compiled: %w", pattern, err)
		}
		var expression strings.Builder
		if err := writeGlobMatcherRegex(&expression, compiled, globCtxTop, true); err != nil {
			return "", fmt.Errorf("glob pattern %q cannot be converted to a regular expression while preserving legacy glob semantics: %w", pattern, err)
		}
		converted = append(converted, expression.String())
	}
	expr := `(?s)^(?:` + strings.Join(converted, "|") + `)$`
	if _, err := regexp.Compile(expr); err != nil {
		return "", fmt.Errorf("glob patterns %q cannot be compiled to a regular expression: %w", patterns, err)
	}
	return expr, nil
}

func writeGlobMatcherRegex(expression *strings.Builder, matcher match.Matcher, ctx globRegexContext, allowEmpty bool) error {
	switch m := matcher.(type) {
	case match.Nothing:
		if ctx != globCtxTop {
			return fmt.Errorf("empty subpattern in %T context", matcher)
		}
		return nil
	case match.Super:
		if isRowInnerOrLast(ctx) {
			return errors.New("wildcard inside fixed-length matcher")
		}
		expression.WriteString(".*")
		return nil
	case match.Any:
		if len(m.Separators) > 0 || isRowInnerOrLast(ctx) {
			return fmt.Errorf("unsupported wildcard matcher %s", m)
		}
		expression.WriteString(".*")
		return nil
	case match.Text:
		if isRowInnerOrLast(ctx) && !isASCIIString(m.Str) {
			return fmt.Errorf("non-ASCII literal %q inside fixed-length glob sequence", m.Str)
		}
		expression.WriteString(regexp.QuoteMeta(m.Str))
		return nil
	case match.Prefix:
		if isRowInnerOrLast(ctx) || ctx == globCtxIndexOtherRight {
			return errors.New("prefix matcher in unsupported position")
		}
		expression.WriteString(regexp.QuoteMeta(m.Prefix))
		expression.WriteString(".*")
		return nil
	case match.Suffix:
		if ctx != globCtxTop {
			return errors.New("suffix matcher outside full-string context")
		}
		expression.WriteString(".*")
		expression.WriteString(regexp.QuoteMeta(m.Suffix))
		return nil
	case match.PrefixAny:
		if len(m.Separators) > 0 || isRowInnerOrLast(ctx) || ctx == globCtxIndexOtherRight {
			return fmt.Errorf("unsupported prefix wildcard matcher %s", m)
		}
		expression.WriteString(regexp.QuoteMeta(m.Prefix))
		expression.WriteString(".*")
		return nil
	case match.SuffixAny:
		if len(m.Separators) > 0 || ctx != globCtxTop {
			return fmt.Errorf("unsupported suffix wildcard matcher %s", m)
		}
		expression.WriteString(".*")
		expression.WriteString(regexp.QuoteMeta(m.Suffix))
		return nil
	case match.PrefixSuffix:
		if isRowInnerOrLast(ctx) || isIndexContext(ctx) {
			return errors.New("prefix/suffix matcher in unsupported position")
		}
		return writeGlobPrefixSuffixRegex(expression, m)
	case match.Contains:
		if m.Not || isRowInnerOrLast(ctx) {
			return fmt.Errorf("unsupported contains matcher %s", m)
		}
		expression.WriteString(".*")
		expression.WriteString(regexp.QuoteMeta(m.Needle))
		expression.WriteString(".*")
		return nil
	case match.Single:
		if len(m.Separators) > 0 {
			return errors.New("unsupported separator-aware single-rune matcher")
		}
		switch ctx {
		case globCtxRowInner:
			return errors.New("single-rune wildcard '?' precedes another fixed-length term")
		case globCtxBTreeNoRightRowLast:
			return errors.New("single-rune wildcard '?' at end of fixed-length search term diverges on invalid UTF-8 bytes")
		case globCtxBTreeNoRight, globCtxIndexOtherRight:
			return errors.New("single-rune wildcard '?' in search position diverges on invalid UTF-8 bytes")
		case globCtxTop:
			if allowEmpty {
				expression.WriteString("(?:.|)")
				return nil
			}
			expression.WriteByte('.')
			return nil
		default:
			expression.WriteByte('.')
			return nil
		}
	case match.List:
		return writeGlobListRegex(expression, m, ctx, allowEmpty)
	case match.Range:
		return writeGlobRangeRegex(expression, m, ctx, allowEmpty)
	case match.EveryOf:
		return writeGlobEveryOfRegex(expression, m, ctx)
	case match.AnyOf:
		if len(m.Matchers) == 0 {
			return errors.New("empty alternation matcher")
		}
		expression.WriteString("(?:")
		for i, child := range m.Matchers {
			if i > 0 {
				expression.WriteByte('|')
			}
			if err := writeGlobMatcherRegex(expression, child, ctx, allowEmpty); err != nil {
				return err
			}
		}
		expression.WriteByte(')')
		return nil
	case match.Row:
		return writeGlobRowRegex(expression, m, ctx)
	case match.BTree:
		if isRowInnerOrLast(ctx) || isIndexContext(ctx) {
			return errors.New("tree matcher in unsupported position")
		}
		// (AnyOf).Len misreports the first fixed-length child's length when an
		// earlier child returns -1, skewing Row/BTree length calculations.
		if hasBrokenAnyOfLen(m) {
			return fmt.Errorf("tree matcher %s contains alternation with inconsistent legacy length", m)
		}
		// (BTree).Match loops strictly while offset < limit, so when m.Value
		// can return a zero-length match and the right branch can match at
		// length <= max(0, RightLengthRunes), legacyglob skips that empty
		// middle match and returns false.
		if matcherIndexCanMatchEmpty(m.Value) &&
			(m.Right == nil || m.RightLengthRunes >= 0 || matcherCanMatchEmpty(m.Right)) {
			return fmt.Errorf("tree matcher %s skips empty middle matches", m)
		}
		if m.Left != nil {
			if err := writeGlobMatcherRegex(expression, m.Left, globCtxTop, m.Left.Len() == -1); err != nil {
				return err
			}
		}
		valueCtx := globCtxIndexOtherRight
		switch m.Right.(type) {
		case nil:
			valueCtx = globCtxBTreeNoRight
		case match.Super:
			valueCtx = globCtxBTreeSuperRight
		}
		if err := writeGlobMatcherRegex(expression, m.Value, valueCtx, false); err != nil {
			return err
		}
		if m.Right != nil {
			return writeGlobMatcherRegex(expression, m.Right, globCtxTop, m.Right.Len() == -1)
		}
		return nil
	default:
		return fmt.Errorf("unsupported glob matcher %T", matcher)
	}
}

func writeGlobListRegex(expression *strings.Builder, list match.List, ctx globRegexContext, allowEmpty bool) error {
	asciiOnly := allASCIIRunes(list.List)
	matchesRuneError := list.Not != slices.Contains(list.List, utf8.RuneError)
	switch ctx {
	case globCtxRowInner:
		if list.Not || !asciiOnly {
			return fmt.Errorf("character class %s precedes another fixed-length term", list)
		}
	case globCtxTopRowLast, globCtxBTreeSuperRightRowLast:
		if !asciiOnly {
			return fmt.Errorf("non-ASCII character class %s inside fixed-length sequence", list)
		}
	case globCtxBTreeNoRightRowLast:
		if !asciiOnly {
			return fmt.Errorf("non-ASCII character class %s inside fixed-length sequence", list)
		}
		if list.Not {
			return fmt.Errorf("negated character class %s at end of fixed-length search term diverges on invalid UTF-8 bytes", list)
		}
	case globCtxBTreeNoRight, globCtxIndexOtherRight:
		if matchesRuneError {
			return fmt.Errorf("character class %s in search position diverges on invalid UTF-8 bytes", list)
		}
	}

	wrapEmpty := ctx == globCtxTop && allowEmpty && matchesRuneError
	if wrapEmpty {
		expression.WriteString("(?:")
	}
	expression.WriteByte('[')
	if list.Not {
		expression.WriteByte('^')
	}
	writeRegexClass(expression, list.List)
	expression.WriteByte(']')
	if wrapEmpty {
		expression.WriteString("|)")
	}
	return nil
}

func writeGlobRangeRegex(expression *strings.Builder, rangeValue match.Range, ctx globRegexContext, allowEmpty bool) error {
	asciiOnly := rangeValue.Lo < utf8.RuneSelf && rangeValue.Hi < utf8.RuneSelf
	runeErrorInRange := rangeValue.Lo <= utf8.RuneError && utf8.RuneError <= rangeValue.Hi
	matchesRuneError := rangeValue.Not != runeErrorInRange
	switch ctx {
	case globCtxRowInner:
		if rangeValue.Not || !asciiOnly {
			return fmt.Errorf("character range %s precedes another fixed-length term", rangeValue)
		}
	case globCtxTopRowLast, globCtxBTreeSuperRightRowLast:
		if !asciiOnly {
			return fmt.Errorf("non-ASCII character range %s inside fixed-length sequence", rangeValue)
		}
	case globCtxBTreeNoRightRowLast:
		if !asciiOnly {
			return fmt.Errorf("non-ASCII character range %s inside fixed-length sequence", rangeValue)
		}
		if rangeValue.Not {
			return fmt.Errorf("negated character range %s at end of fixed-length search term diverges on invalid UTF-8 bytes", rangeValue)
		}
	case globCtxBTreeNoRight, globCtxIndexOtherRight:
		if matchesRuneError {
			return fmt.Errorf("character range %s in search position diverges on invalid UTF-8 bytes", rangeValue)
		}
	}

	wrapEmpty := ctx == globCtxTop && allowEmpty && matchesRuneError
	if wrapEmpty {
		expression.WriteString("(?:")
	}
	expression.WriteByte('[')
	if rangeValue.Not {
		expression.WriteByte('^')
	}
	writeRegexClass(expression, []rune{rangeValue.Lo})
	expression.WriteByte('-')
	writeRegexClass(expression, []rune{rangeValue.Hi})
	expression.WriteByte(']')
	if wrapEmpty {
		expression.WriteString("|)")
	}
	return nil
}

const maxRegexRepeatCount = 1000

func writeGlobEveryOfRegex(expression *strings.Builder, every match.EveryOf, ctx globRegexContext) error {
	if ctx != globCtxTop {
		return fmt.Errorf("unsupported conjunction matcher %s", every)
	}
	var hasMin, hasMax, hasNegContains bool
	var minLimit, maxLimit int
	var excluded rune
	for _, child := range every.Matchers {
		switch c := child.(type) {
		case match.Min:
			hasMin = true
			minLimit = c.Limit
		case match.Max:
			hasMax = true
			maxLimit = c.Limit
		case match.Contains:
			if !c.Not || hasNegContains || utf8.RuneCountInString(c.Needle) != 1 {
				return fmt.Errorf("legacy negated character class sequence compiles to substring check %s", every)
			}
			hasNegContains = true
			excluded, _ = utf8.DecodeRuneInString(c.Needle)
		default:
			return fmt.Errorf("unsupported conjunction matcher %s", every)
		}
	}
	if !hasMin || !hasMax || !hasNegContains || minLimit != maxLimit || minLimit <= 0 {
		return fmt.Errorf("unsupported conjunction matcher %s", every)
	}
	for remaining := minLimit; remaining > 0; {
		chunk := min(remaining, maxRegexRepeatCount)
		expression.WriteString("[^")
		writeRegexClass(expression, []rune{excluded})
		expression.WriteString("]{")
		expression.WriteString(strconv.Itoa(chunk))
		expression.WriteByte('}')
		remaining -= chunk
	}
	return nil
}

func writeGlobRowRegex(expression *strings.Builder, row match.Row, ctx globRegexContext) error {
	if len(row.Matchers) == 0 {
		return errors.New("empty fixed-length matcher")
	}
	if hasBrokenAnyOfLen(row) {
		return fmt.Errorf("fixed-length matcher %s contains alternation with inconsistent legacy length", row)
	}

	var lastCtx globRegexContext
	allowTrailingSingles := false
	switch ctx {
	case globCtxRowInner, globCtxIndexOtherRight:
		lastCtx = globCtxRowInner
	case globCtxTop, globCtxTopRowLast:
		lastCtx = globCtxTopRowLast
		allowTrailingSingles = true
	case globCtxBTreeNoRight, globCtxBTreeNoRightRowLast:
		lastCtx = globCtxBTreeNoRightRowLast
	case globCtxBTreeSuperRight, globCtxBTreeSuperRightRowLast:
		lastCtx = globCtxBTreeSuperRightRowLast
	default:
		return fmt.Errorf("unsupported fixed-length context for %s", row)
	}

	lastIndex := len(row.Matchers) - 1
	if allowTrailingSingles {
		for lastIndex >= 0 {
			s, ok := row.Matchers[lastIndex].(match.Single)
			if !ok || len(s.Separators) > 0 {
				break
			}
			lastIndex--
		}
		if lastIndex < len(row.Matchers)-1 {
			for i := 0; i <= lastIndex; i++ {
				if err := writeGlobMatcherRegex(expression, row.Matchers[i], globCtxRowInner, false); err != nil {
					return err
				}
			}
			for i := lastIndex + 1; i < len(row.Matchers); i++ {
				expression.WriteByte('.')
			}
			return nil
		}
	}

	for i := 0; i < len(row.Matchers)-1; i++ {
		if err := writeGlobMatcherRegex(expression, row.Matchers[i], globCtxRowInner, false); err != nil {
			return err
		}
	}
	return writeGlobMatcherRegex(expression, row.Matchers[len(row.Matchers)-1], lastCtx, false)
}

const maxPrefixSuffixOverlapBytes = 4096

func writeGlobPrefixSuffixRegex(expression *strings.Builder, m match.PrefixSuffix) error {
	maxOverlap := min(len(m.Prefix), len(m.Suffix))
	var overlaps []string
	totalBytes := 0
	for k := maxOverlap; k >= 1; k-- {
		if !strings.HasSuffix(m.Prefix, m.Suffix[:k]) {
			continue
		}
		quoted := regexp.QuoteMeta(m.Prefix + m.Suffix[k:])
		totalBytes += len(quoted)
		if totalBytes > maxPrefixSuffixOverlapBytes {
			return fmt.Errorf("overlapping prefix/suffix matcher %s exceeds %d regex bytes", m, maxPrefixSuffixOverlapBytes)
		}
		overlaps = append(overlaps, quoted)
	}
	if len(overlaps) == 0 {
		expression.WriteString(regexp.QuoteMeta(m.Prefix))
		expression.WriteString(".*")
		expression.WriteString(regexp.QuoteMeta(m.Suffix))
		return nil
	}
	expression.WriteString("(?:")
	expression.WriteString(regexp.QuoteMeta(m.Prefix))
	expression.WriteString(".*")
	expression.WriteString(regexp.QuoteMeta(m.Suffix))
	for _, overlap := range overlaps {
		expression.WriteByte('|')
		expression.WriteString(overlap)
	}
	expression.WriteByte(')')
	return nil
}

func hasBrokenAnyOfLen(matcher match.Matcher) bool {
	switch m := matcher.(type) {
	case match.AnyOf:
		if slices.ContainsFunc(m.Matchers, hasBrokenAnyOfLen) {
			return true
		}
		if len(m.Matchers) == 0 {
			return false
		}
		expected := m.Matchers[0].Len()
		for _, child := range m.Matchers[1:] {
			if child.Len() != expected {
				expected = -1
				break
			}
		}
		return m.Len() != expected
	case match.Row:
		return slices.ContainsFunc(m.Matchers, hasBrokenAnyOfLen)
	case match.BTree:
		return hasBrokenAnyOfLen(m.Value) || hasBrokenAnyOfLen(m.Left) || hasBrokenAnyOfLen(m.Right)
	case match.EveryOf:
		return slices.ContainsFunc(m.Matchers, hasBrokenAnyOfLen)
	default:
		return false
	}
}

func matcherCanMatchEmpty(matcher match.Matcher) bool {
	switch m := matcher.(type) {
	case match.Nothing, match.Super, match.Any:
		return true
	case match.Text:
		return m.Str == ""
	case match.Prefix:
		return m.Prefix == ""
	case match.Suffix:
		return m.Suffix == ""
	case match.PrefixAny:
		return m.Prefix == ""
	case match.SuffixAny:
		return m.Suffix == ""
	case match.PrefixSuffix:
		return m.Prefix == "" && m.Suffix == ""
	case match.Contains:
		return m.Not != (m.Needle == "")
	case match.Single:
		return !slices.Contains(m.Separators, utf8.RuneError)
	case match.List:
		return m.Not != slices.Contains(m.List, utf8.RuneError)
	case match.Range:
		return m.Not != (m.Lo <= utf8.RuneError && utf8.RuneError <= m.Hi)
	case match.Min:
		return m.Limit <= 0
	case match.Max:
		return m.Limit >= 0
	case match.EveryOf:
		for _, child := range m.Matchers {
			if !matcherCanMatchEmpty(child) {
				return false
			}
		}
		return true
	case match.AnyOf:
		return slices.ContainsFunc(m.Matchers, matcherCanMatchEmpty)
	case match.Row:
		return m.RunesLength == 0
	case match.BTree:
		return false
	default:
		return true
	}
}

func matcherIndexCanMatchEmpty(matcher match.Matcher) bool {
	switch m := matcher.(type) {
	case match.Nothing, match.Super, match.Any, match.Max:
		return true
	case match.Text:
		return m.Str == ""
	case match.Prefix:
		return m.Prefix == ""
	case match.Suffix:
		return m.Suffix == ""
	case match.PrefixAny:
		return m.Prefix == ""
	case match.SuffixAny:
		return m.Suffix == ""
	case match.PrefixSuffix:
		return m.Prefix == "" && m.Suffix == ""
	case match.Contains:
		return m.Not != (m.Needle == "")
	case match.Single, match.List, match.Range, match.Min, match.BTree:
		return false
	case match.EveryOf:
		for _, child := range m.Matchers {
			if !matcherIndexCanMatchEmpty(child) {
				return false
			}
		}
		return true
	case match.AnyOf:
		return slices.ContainsFunc(m.Matchers, matcherIndexCanMatchEmpty)
	case match.Row:
		return m.RunesLength == 0
	default:
		return true
	}
}

func isRowInnerOrLast(ctx globRegexContext) bool {
	return ctx == globCtxRowInner ||
		ctx == globCtxTopRowLast ||
		ctx == globCtxBTreeNoRightRowLast ||
		ctx == globCtxBTreeSuperRightRowLast
}

func isIndexContext(ctx globRegexContext) bool {
	return ctx == globCtxBTreeNoRight ||
		ctx == globCtxBTreeSuperRight ||
		ctx == globCtxIndexOtherRight
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func allASCIIRunes(values []rune) bool {
	for _, r := range values {
		if r >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func writeRegexClass(expression *strings.Builder, values []rune) {
	for _, value := range values {
		expression.WriteString(`\x{`)
		expression.WriteString(strconv.FormatInt(int64(value), 16))
		expression.WriteByte('}')
	}
}

func globString(g services.GlobAttr) string {
	value, err := g.MarshalYAML()
	if err != nil {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}

func regexMap(values map[string]*services.RegexpAttr) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		if value == nil {
			continue
		}
		out[key] = regexMapPattern(value)
	}
	return out
}

func regexMetadataMap(values services.MetadataRegexMap) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		if key == services.AttrNamespace || value == nil {
			continue
		}
		out[key] = regexMapPattern(value)
	}
	return out
}

func regexMapPattern(value *services.RegexpAttr) string {
	if !value.IsSet() {
		return ".*"
	}
	if expr := regexString(*value); expr != "" {
		return expr
	}
	return ".*"
}

func regexString(r services.RegexpAttr) string {
	value, err := r.MarshalYAML()
	if err != nil {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}
