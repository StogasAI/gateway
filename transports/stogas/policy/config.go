package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
	_ "time/tzdata"
)

const (
	CompilerVersion = 1
	MaxSorts        = 4
	MaxRetries      = 3
	MaxFallbacks    = 2
	// Without a policy value a request makes one call: no retry and no fallback.
	DefaultFallbacks  = 0
	MaxRequestTimeout = time.Hour
	// Without a policy value only the total limit applies. Models reason for
	// minutes without output, and expiry neither stops nor refunds the call.
	DefaultOutputIdleTimeout = MaxRequestTimeout
)

var (
	// ErrInvalidConfig matches every error of a policy that does not compile or combine. The error
	// itself says only why, so whoever shows it names the policy.
	ErrInvalidConfig = errors.New("the policy is invalid")
	nodeIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	// The contract's timeZoneSchema: only UTC and Area/Location names mean the same zone everywhere
	// a policy is read. LoadLocation alone would also take Local, an empty name and abbreviations.
	timeZonePattern = regexp.MustCompile(`^(?:UTC|[A-Z][A-Za-z]*(?:/[A-Za-z0-9_+-]+)+)$`)
)

type Config struct {
	ActiveLimits            []LimitMatch        `json:"-"`
	ActiveEncryptedSections []EncryptedSections `json:"-"`
	ReportOnlyRules         []ReportOnlyRule    `json:"-"`
	sources                 []ScopedSource
	// conditional is set when a rule, a limit or an encrypted section waits for Activate.
	conditional bool
	// copiedBytes is the size of the sources that composition copied without
	// the rules and limits that the chain skips.
	copiedBytes      int64
	activated        bool
	requiredSettings Permission
	sortOrigins      []Origin
	requiredSorts    int
	// affinityOrigin names the policy, and for a default its rule, that set Routing.Affinity.
	affinityOrigin         *Origin
	RequiredEncryptionKeys []string      `json:"-"`
	ProcessingSources      []*Processing `json:"-"`
	// processingOrigins locates the policy or the rule of each of ProcessingSources.
	processingOrigins []Origin
	Access            *Access           `json:"access"`
	Input             *Input            `json:"input,omitempty"`
	Output            *Output           `json:"output,omitempty"`
	Timeouts          *Timeouts         `json:"timeouts,omitempty"`
	CompilerVersion   int               `json:"compilerVersion"`
	Processing        *Processing       `json:"processing"`
	Routing           Routing           `json:"routing"`
	RequestPermission RequestPermission `json:"requestPermission"`
	Schema            string            `json:"schema"`
}

func (c *Config) validate() error {
	if c == nil || c.Schema != "stogas.key-config.compiled.v1" || c.CompilerVersion != CompilerVersion {
		return configError("unsupported schema or compiler version")
	}
	if c.Routing.Retries < 0 || c.Routing.Retries > MaxRetries {
		return configError("routing.retries must be an integer from 0 to 3")
	}
	if c.Routing.Fallbacks < 0 || c.Routing.Fallbacks > MaxFallbacks {
		return configError("routing.fallbacks must be an integer from 0 to 2")
	}
	if a := c.Routing.Affinity; a != "" && a != AffinityConversation && a != AffinityNone {
		return configError("routing.affinity must be conversation or none")
	}
	if o := c.Routing.FallbackOrder; o != "" && !validFallbackOrder(o) {
		return errFallbackOrder
	}
	if m := c.Routing.MissingEncryptionKeys; m != "" && !validMissingEncryptionKeys(m) {
		return configError("routing.missingEncryptionKeys must be skip or refuse")
	}
	if c.Timeouts != nil {
		if *c.Timeouts == (Timeouts{}) {
			return configError("timeouts requires totalSeconds or outputIdleSeconds")
		}
		for _, field := range []struct {
			name  string
			value *int
		}{{"totalSeconds", c.Timeouts.TotalSeconds}, {"outputIdleSeconds", c.Timeouts.OutputIdleSeconds}} {
			if field.value != nil && (*field.value < 1 || *field.value > int(MaxRequestTimeout/time.Second)) {
				return configError("timeouts.%s must be an integer from 1 to 3600", field.name)
			}
		}
	}
	for _, lists := range c.Routing.Nodes {
		if err := lists.validate("routing.nodes"); err != nil {
			return err
		}
	}
	if err := c.Routing.Query.validate(); err != nil {
		return err
	}

	if err := c.Access.validate(); err != nil {
		return err
	}
	if err := c.Input.validate(); err != nil {
		return err
	}
	if err := c.Output.validate(); err != nil {
		return err
	}
	if err := c.Processing.validate(); err != nil {
		return err
	}
	return nil
}

func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

// invalidConfig is the reason why a policy does not compile or combine.
type invalidConfig string

func (reason invalidConfig) Error() string        { return string(reason) }
func (reason invalidConfig) Is(target error) bool { return target == ErrInvalidConfig }

func configError(format string, arguments ...any) error {
	return invalidConfig(fmt.Sprintf(format, arguments...))
}

func (c *Config) Activated() bool { return c != nil && c.activated }
