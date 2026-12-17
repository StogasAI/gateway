// Package awsname checks the names that a customer's AWS sign-in states. An
// organization signs in to AWS's commercial Regions, at a host that the Region
// names, so no other value may reach that host.
package awsname

import "regexp"

var (
	region = regexp.MustCompile(`^(af|ap|ca|eu|il|me|mx|sa|us)-(central|east|west|north|south|northeast|northwest|southeast|southwest)-[1-9][0-9]?$`)
	role   = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,576}$`)
)

// Region reports whether a value names a commercial AWS Region.
func Region(value string) bool { return region.MatchString(value) }

// Role reports whether a value is the ARN of an IAM role in AWS's commercial partition.
func Role(value string) bool { return role.MatchString(value) }
