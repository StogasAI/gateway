package policy

import (
	"cmp"
	"regexp"
	"time"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

const (
	MaxSorts     = 8
	MaxRetries   = 3
	MaxFallbacks = 2
	// Without a policy value a request makes one call: no retry and no fallback.
	DefaultFallbacks  = 0
	MaxRequestTimeout = time.Hour
	// Without a policy value only the total limit applies. Models reason for
	// minutes without output, and expiry neither stops nor refunds the call.
	DefaultOutputIdleTimeout = MaxRequestTimeout
)

var (
	// ErrInvalidConfig matches every error of a policy that does not compile or combine, which is a
	// setting.Issue. It says where and why, so whoever shows it names the policy.
	ErrInvalidConfig = setting.ErrInvalid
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
	// metadata holds the pairs of a composed chain, and Metadata those of one policy.
	metadata          PolicyMetadata
	Metadata          Metadata          `json:"-"`
	Access            *Access           `json:"access"`
	Input             *Input            `json:"input,omitempty"`
	Output            *Output           `json:"output,omitempty"`
	Timeouts          *Timeouts         `json:"timeouts,omitempty"`
	Processing        *Processing       `json:"processing"`
	Routing           Routing           `json:"routing"`
	RequestPermission RequestPermission `json:"requestPermission"`
}

func (c *Config) validate() error {
	return cmp.Or(
		setting.Within("routing", c.Routing.validate()),
		setting.Within("timeouts", c.Timeouts.validate()),
		setting.Within("access", c.Access.validate()),
		setting.Within("input", c.Input.validate()),
		setting.Within("output", c.Output.validate()),
		setting.Within("metadata", c.Metadata.validate()),
		c.Processing.validate(),
	)
}

// configError is what is wrong with a policy as a whole, or with how policies combine.
func configError(format string, arguments ...any) error {
	return setting.At("", format, arguments...)
}

func (c *Config) Activated() bool { return c != nil && c.activated }
