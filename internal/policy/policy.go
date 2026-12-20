// Package policy implements a declarative, heterogeneous release trust policy
// prototype aligned with zarf-dev/zarf#4899 (Trusted Signers), ZEP-0038
// (proposals#40 unmatched-image fail-closed vs fail-open semantics), and Fulcio
// GitHub Actions source-ref OID pinning (zarf-dev/zarf#5743).
package policy

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// UnmatchedMode controls behavior when an artifact matches no policy rule
// (addressing @bburky's open ZEP-0038 / proposals#40 question).
type UnmatchedMode string

const (
	UnmatchedFailClosed UnmatchedMode = "fail-closed"
	UnmatchedFailOpen   UnmatchedMode = "fail-open"
)

// TrustPolicy defines heterogeneous verification rules across a release or
// multi-project air-gap bundle.
type TrustPolicy struct {
	APIVersion       string        `yaml:"apiVersion" json:"apiVersion"`
	Kind             string        `yaml:"kind" json:"kind"`
	DefaultUnmatched UnmatchedMode `yaml:"defaultUnmatched" json:"defaultUnmatched"`
	TrustedRootPath  string        `yaml:"trustedRootPath" json:"trustedRootPath"`
	RequireSCT       bool          `yaml:"requireSCT" json:"requireSCT"`
	RequireTlog      bool          `yaml:"requireTlog" json:"requireTlog"`
	RequireTSA       bool          `yaml:"requireTSA" json:"requireTSA"`
	Signers          []SignerRule  `yaml:"signers" json:"signers"`
}

// SignerRule binds an OCI reference glob (or exact target ID) to one or more
// acceptable trust methods (keyless Fulcio OIDC and/or static/KMS public key).
type SignerRule struct {
	Name                  string `yaml:"name" json:"name"`
	MatchRef              string `yaml:"matchRef" json:"matchRef"`
	Method                string `yaml:"method" json:"method"` // "keyless", "key", "dual", "expect-unsigned", "legacy-cosign"
	CertificateIssuer     string `yaml:"certificateIssuer,omitempty" json:"certificateIssuer,omitempty"`
	CertificateIdentity   string `yaml:"certificateIdentity,omitempty" json:"certificateIdentity,omitempty"`
	CertificateIdentityRe string `yaml:"certificateIdentityRegexp,omitempty" json:"certificateIdentityRegexp,omitempty"`
	// SourceRepositoryURI pins Fulcio OID 1.3.6.1.4.1.57264.1.12.
	SourceRepositoryURI string `yaml:"sourceRepositoryURI,omitempty" json:"sourceRepositoryURI,omitempty"`
	// SourceRepositoryRef pins Fulcio OID 1.3.6.1.4.1.57264.1.14 to prevent
	// reusable-workflow (workflow_call) SAN spoofing across branches (#5743).
	SourceRepositoryRef   string `yaml:"sourceRepositoryRef,omitempty" json:"sourceRepositoryRef,omitempty"`
	PublicKeyPath         string `yaml:"publicKeyPath,omitempty" json:"publicKeyPath,omitempty"`
	PublicKeyHint         string `yaml:"publicKeyHint,omitempty" json:"publicKeyHint,omitempty"`
	RequirePerArchSigning bool   `yaml:"requirePerArchSigning,omitempty" json:"requirePerArchSigning,omitempty"`
	RequireTSA            *bool  `yaml:"requireTSA,omitempty" json:"requireTSA,omitempty"`
	RequireTlog           *bool  `yaml:"requireTlog,omitempty" json:"requireTlog,omitempty"`
	RequireSCT            *bool  `yaml:"requireSCT,omitempty" json:"requireSCT,omitempty"`
	Notes                 string `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// Load reads and strictly validates a TrustPolicy YAML file.
func Load(filePath string) (*TrustPolicy, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read trust policy %s: %w", filePath, err)
	}
	var p TrustPolicy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse trust policy %s: %w", filePath, err)
	}
	if p.DefaultUnmatched == "" {
		p.DefaultUnmatched = UnmatchedFailClosed
	}
	if p.DefaultUnmatched != UnmatchedFailClosed && p.DefaultUnmatched != UnmatchedFailOpen {
		return nil, fmt.Errorf("invalid defaultUnmatched %q: must be fail-closed or fail-open", p.DefaultUnmatched)
	}
	for i, s := range p.Signers {
		if err := validateRule(i, s); err != nil {
			return nil, err
		}
	}
	return &p, nil
}

func validateRule(i int, s SignerRule) error {
	if s.MatchRef == "" {
		return fmt.Errorf("signer[%d] (%s) missing matchRef", i, s.Name)
	}
	switch s.Method {
	case "keyless":
		if s.CertificateIssuer == "" || (s.CertificateIdentity == "" && s.CertificateIdentityRe == "") {
			return fmt.Errorf("signer[%d] (%s) keyless method requires certificateIssuer and certificateIdentity/certificateIdentityRegexp", i, s.Name)
		}
	case "key":
		if s.PublicKeyPath == "" {
			return fmt.Errorf("signer[%d] (%s) key method requires publicKeyPath", i, s.Name)
		}
	case "dual":
		if s.PublicKeyPath == "" || s.CertificateIssuer == "" || (s.CertificateIdentity == "" && s.CertificateIdentityRe == "") {
			return fmt.Errorf("signer[%d] (%s) dual method requires both keyless identity fields and publicKeyPath", i, s.Name)
		}
	case "expect-unsigned", "legacy-cosign":
		// Control rules require no verification material.
	default:
		return fmt.Errorf("signer[%d] (%s) invalid method %q: must be keyless, key, dual, expect-unsigned, or legacy-cosign", i, s.Name, s.Method)
	}
	if s.CertificateIdentityRe != "" {
		if _, err := regexp.Compile(s.CertificateIdentityRe); err != nil {
			return fmt.Errorf("signer[%d] (%s) invalid certificateIdentityRegexp: %w", i, s.Name, err)
		}
	}
	return nil
}

// Match selects the most-specific matching SignerRule for an OCI ref
// (following ZEP-0038 specificity scoring: exact > longest literal prefix > glob).
func (p *TrustPolicy) Match(ref string) (*SignerRule, error) {
	refClean := stripDigestOrKeep(ref)
	var best *SignerRule
	bestScore := -1

	for i := range p.Signers {
		rule := &p.Signers[i]
		ok, score := matchGlobScore(rule.MatchRef, refClean)
		if !ok {
			ok, score = matchGlobScore(rule.MatchRef, ref)
		}
		if ok && score > bestScore {
			best = rule
			bestScore = score
		}
	}

	if best != nil {
		return best, nil
	}
	if p.DefaultUnmatched == UnmatchedFailOpen {
		return nil, nil
	}
	return nil, fmt.Errorf("unmatched artifact %q rejected by fail-closed policy (ZEP-0038)", ref)
}

func stripDigestOrKeep(ref string) string {
	for _, alg := range []string{"@sha256:", "@sha384:", "@sha512:"} {
		if idx := strings.Index(ref, alg); idx > 0 {
			return ref[:idx]
		}
	}
	return ref
}

// matchGlobScore supports path-style globs including '**' wildcard segments
// and returns a deterministic specificity score (higher = more specific).
func matchGlobScore(pattern, candidate string) (bool, int) {
	if pattern == candidate {
		return true, 10000 + len(pattern)
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		if i+1 < len(pattern) && pattern[i] == '*' && pattern[i+1] == '*' {
			b.WriteString(".*")
			i++
			continue
		}
		switch pattern[i] {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		matched, _ := path.Match(pattern, candidate)
		return matched, len(pattern)
	}
	if !re.MatchString(candidate) {
		return false, -1
	}
	literals := len(strings.ReplaceAll(strings.ReplaceAll(pattern, "*", ""), "?", ""))
	return true, literals
}

// EffectiveBool returns ruleOverride when non-nil, else policyDefault.
func EffectiveBool(ruleOverride *bool, policyDefault bool) bool {
	if ruleOverride != nil {
		return *ruleOverride
	}
	return policyDefault
}
