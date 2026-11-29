package bedrock

import (
	"context"
	"testing"

	schemas "github.com/maximhq/bifrost/core/schemas"
)

func withoutHostCloudCredentials(t *testing.T) {
	t.Helper()
	previous := schemas.UseHostCloudCredentials
	schemas.UseHostCloudCredentials = false
	t.Cleanup(func() { schemas.UseHostCloudCredentials = previous })
}

func TestResolveAWSCredentialsRefusesHostIdentityWhenDisabled(t *testing.T) {
	withoutHostCloudCredentials(t)
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	defer ctx.Cancel()
	role := &schemas.SecretVar{Val: "arn:aws:iam::123456789012:role/bedrock"}
	for name, cfg := range map[string]*schemas.BedrockKeyConfig{
		"nil config":          nil,
		"empty keys":          {},
		"role without source": {RoleARN: role},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ResolveAWSCredentials(ctx, cfg, "us-east-1"); err == nil || err.Error.Message != schemas.ErrHostCloudCredentials.Error() {
				t.Fatalf("ResolveAWSCredentials() error = %v, want the host-identity refusal", err)
			}
		})
	}
	creds, err := ResolveAWSCredentials(ctx, &schemas.BedrockKeyConfig{AccessKey: schemas.SecretVar{Val: "AKIAEXAMPLE"}, SecretKey: schemas.SecretVar{Val: "secret"}}, "us-east-1")
	if err != nil || creds.AccessKeyID != "AKIAEXAMPLE" || creds.SecretAccessKey != "secret" {
		t.Fatalf("explicit keys = %+v, %v; want them unchanged", creds, err)
	}
	if err := uploadToS3(ctx, "", "", nil, "us-east-1", "bucket", "key", nil); err == nil || err.Error.Message != schemas.ErrHostCloudCredentials.Error() {
		t.Fatalf("uploadToS3() error = %v, want the host-identity refusal", err)
	}
	if err := signAWSRequestFastHTTP(ctx, nil, nil, "", "", nil, "us-east-1", "bedrock"); err == nil || err.Error.Message != schemas.ErrHostCloudCredentials.Error() {
		t.Fatalf("signAWSRequestFastHTTP() error = %v, want the host-identity refusal", err)
	}
}

func TestSigningKeyDependsOnTheSecret(t *testing.T) {
	one := getSigningKey("AKIAEXAMPLE", "one", "20261031", "us-east-1", "bedrock")
	two := getSigningKey("AKIAEXAMPLE", "two", "20261031", "us-east-1", "bedrock")
	if string(one) == string(two) {
		t.Fatal("two secrets for one access key ID produced the same signing key")
	}
}
