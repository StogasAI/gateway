package redaction

import (
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// everyTokenFormat runs a test of each format with the text that writes it in the table.
func everyTokenFormat(t *testing.T, test func(t *testing.T, format *tokenFormat)) {
	t.Helper()
	for _, service := range slices.Sorted(maps.Keys(tokenFormats)) {
		for written := range strings.FieldsSeq(tokenFormats[service]) {
			t.Run(service+"/"+written, func(t *testing.T) { test(t, parseTokenFormat(written)) })
		}
	}
}

// tokenOf writes a token of a format. Each class part has the length that length gives it.
func tokenOf(format *tokenFormat, length func(tokenPart) int, character func(*[256]bool) byte) string {
	var token strings.Builder
	for _, part := range format.parts {
		token.WriteString(part.literal)
		if part.literal == "" {
			for range length(part) {
				token.WriteByte(character(tokenClasses[part.class].holds))
			}
		}
	}
	return token.String()
}

func leastLength(part tokenPart) int { return part.least }

func longerLength(part tokenPart) int { return min(part.most, part.least+60) }

// randomCharacters gives letters and digits of a class, with a digit, a small letter and a capital in turn,
// as far as the class has them, so that no token is made of words by chance.
func randomCharacters(random *rand.Rand) func(*[256]bool) byte {
	turn := 0
	return func(class *[256]bool) byte {
		turn++
		for {
			character := byte(random.IntN(128))
			if !class[character] || !isASCIIAlphanumeric(character) {
				continue
			}
			wanted := [...]func(byte) bool{isASCIIDigit, isASCIILetter, isASCIIUpper}[turn%3]
			if wanted(character) || !slices.ContainsFunc([]byte("3aA"), func(one byte) bool { return class[one] && wanted(one) }) {
				return character
			}
		}
	}
}

func TestTokenFormats(t *testing.T) {
	seen := map[string]bool{}
	everyTokenFormat(t, func(t *testing.T, format *tokenFormat) {
		_, written, _ := strings.Cut(strings.TrimPrefix(t.Name(), "TestTokenFormats/"), "/")
		if seen[strings.TrimPrefix(written, "!")] {
			t.Error("the table has this format twice")
		}
		seen[strings.TrimPrefix(written, "!")] = true
		characters := 0
		for _, part := range format.parts {
			if characters += len(part.literal); part.literal != "" {
				continue
			}
			if part.class < 0 || part.least < 1 || part.most < part.least {
				t.Fatalf("the part %#v matches nothing", part)
			}
			characters += part.least
		}
		if first := format.parts[0]; characters < 16 || len(format.marker) < 2 && first.least == first.most || first.literal != "" && len(first.literal) < 2 {
			t.Fatal("the format is too short to tell a token from other text")
		}

		random := rand.New(rand.NewPCG(1, 2))
		arounds := []string{"%", "Use %.", `{"key":"%"}`, "key=%&next=1", "(%)", `first\n%\nlast`, "Bearer %, then", "钥%匙"}
		if format.parts[0].literal != "" {
			arounds = append(arounds, "https://%")
		}
		for range 20 {
			for _, length := range []func(tokenPart) int{leastLength, longerLength} {
				token := tokenOf(format, length, randomCharacters(random))
				for _, around := range arounds {
					source := strings.Replace(around, "%", token, 1)
					if found := vendorTokens(source); !slices.Equal(found, []string{token}) {
						t.Fatalf("%q holds %q", source, found)
					}
				}
				for _, around := range []string{"a%", "_%", "%Z", "%_"} {
					source := strings.Replace(around, "%", token, 1)
					if found := vendorTokens(source); slices.Contains(found, token) {
						t.Fatalf("a part of %q was taken for a token: %q", source, found)
					}
				}
			}
		}

		// The characters of an example say nothing.
		for _, character := range []byte("xX0*") {
			masked := tokenOf(format, leastLength, func(class *[256]bool) byte {
				if character != '*' && !class[character] {
					return 'F'
				}
				return character
			})
			if found := vendorTokens(masked); found != nil {
				t.Errorf("%q holds %q", masked, found)
			}
		}
	})
}

func vendorTokens(text string) (tokens []string) {
	found := &matchList{redactor: &Redactor{}}
	scanVendorTokens([]byte(text), found)
	for _, match := range normalizeMatches(found.all) {
		tokens = append(tokens, text[match.start:match.end])
	}
	return tokens
}

// Tokens in the forms that the services' documents show, with other characters. This package's tests
// write each token in two parts, so that secret scanners, such as GitHub's push protection, do not take
// it for a leaked key.
func TestTokensAsServicesWriteThem(t *testing.T) {
	t.Parallel()
	jwt := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiIxMjM0NTYiLCJpYXQiOjE3NjAwMDAwMDAsImV4cCI6MTc2MDAwMzYwMH0.Qm9iX3NpZ25hdHVyZV8wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA"
	for _, token := range []string{
		"AKIA" + "7QWERTY9STOGAS12",
		"bedrock-api-key-" + "YmVkcm9jay5hbWF6b25hd3MuY29tLz9BY3Rpb249Q2FsbFdpdGhCZWFyZXJUb2tlbiZYLUFtei1BbGdvcml0aG09QVdTNC1ITUFDLVNIQTI1Ng==",
		"ABSK" + "QmVkcm9ja0FQSUtleS1hYmNkLWF0LTEyMzQ1Njc4OTAxMjpBYkNkRWZHaElqS2xNbk9wUXJTdFV2V3hZejAxMjM0NTY3ODkrL0FiQ2RFZkdoSWo=",
		"ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a",
		// An installation token holds a signed document since 2026.
		"ghs_" + jwt,
		"github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ012345678",
		"glpat-" + "Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8Stu.ab1234567",
		"glrt-" + "t3_Ab1Cd2Ef3Gh4Jk5Lm6Np",
		"xoxb-" + "2048123456789-2048123456790-Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8",
		"xapp-" + "1-A0123BCDEFG-1234567890123-0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9",
		"https://hooks.slack.com/services/" + "T0A1B2C3D/B4D5E6F7G/AbCdEf0123456789AbCdEf01",
		"https://hooks.slack.com/triggers/" + "T0A1B2C3D/1234567890123/a1b2c3d4e5f60718293a4b5c6d7e8f90",
		"sk-ant-" + "api03-Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr0St1Uv2Wx3Yz4Ab5Cd6Ef7Gh8Jk9Lm0Np1Qr2-Ab1Cd2AA",
		"sk-" + "proj-Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2_Ab3Cd4Ef5Gh6-Jk7Lm8Np9Qr0St1T3BlbkFJUv2Wx3Yz4Ab5Cd6Ef7Gh8",
		"sk-" + "Ab1Cd2Ef3Gh4Jk5Lm6Np7T3BlbkFJQr8St9Uv0Wx1Yz2Ab3Cd4",
		"AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
		"AQ." + "Ab8RN6Kx0Lm2Np4Qr6St8Uv0Wx2Yz4Ab6Cd8Ef0Gh2Jk4Lm6Np8Q",
		"1234567890:" + "AAH7k2Lm9Np4Qr6St8Uv0Wx2Yz4Ab6Cd8Ef",
		"MTk4NjIyNDgzNDcxOTI1MjQ4." + "Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs",
		"https://discord.com/api/webhooks/" + "123456789012345678/Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr0St1Uv2W",
		"SG." + "Ab1Cd2Ef3Gh4Jk5Lm6Np7Q.r8St9Uv0Wx1Yz2Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr0St1Uv2",
		"sk_live_" + "51Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr0St1Uv2Wx3Yz4Ab5Cd6Ef7Gh8Jk9Lm0Np1Qr200Ab1Cd2Ef",
		"whsec_" + "Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx",
		"hvs." + "CAESIAb1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2Ab3Cd4Gh4KHGh2cy5BYjFDZDJFZjNHaDRKazVMbTZOcDc",
		"dapi" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9-2",
		"A3-" + "ABC123-ABCDEFGHIJK-ABCDE-FGHIJ-KLMNO",
		"AGE-SECRET-KEY-" + "1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE6",
		"7Qk8Q~" + "Ab1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Y",
		"0a1b2c3d4e5f60718293a4b5c6d7e8f9" + "-us21",
		"00D5g000004Ab1C!" + "AQ8AQAb1Cd2Ef3Gh4Jk5Lm6Np7Qr8St9Uv0Wx1Yz2Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr0St1Uv2Wx3Yz4Ab5Cd6Ef7.Gh8Jk9",
		"secret-token:" + "E92FB7EB-D882-47A4-A265-A0B6135DC842%20foo",
	} {
		for _, around := range []string{"%", "export KEY=%\n", `"%",`, "(%).", "Authorization: Bearer %"} {
			source := strings.Replace(around, "%", token, 1)
			if found := vendorTokens(source); len(found) != 1 || !strings.Contains(found[0], strings.TrimPrefix(token, "https://")) {
				t.Errorf("%q holds %q", source, found)
			}
		}
	}
}

// Names, examples and parts of other values that start like a token.
func TestTextThatStartsLikeAToken(t *testing.T) {
	t.Parallel()
	for _, source := range []string{
		"sk-learn-extra-estimators-and-transformers", "sk-button-toggle-checked-disabled-outline-2", "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"sk-...", "sk-proj-...", "sk-ant-api03-...", "sk-ant-<your key>", "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "ghp_************************************",
		"github_pat_" + strings.Repeat("A1b2C3d4", 10) + "Z9", "xapp-1-EXAMPLE-123-example", "https://hooks.slack.com/triggers/short",
		"https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX", "AKIAIOSFODNN7EXAMPLE", "AKIAXXXXXXXXXXXXXXXX",
		"md-button-toggle-appearance", "pa-notification-preferences-and-channel-settings-x", "fw_updateDeviceFirmwareVersionNumber", "re_compile_pattern_with_flags_and_groups",
		"live_stream_notification_subscription_settings", "test_parses_the_response_when_it_is_empty_", "key-value-store-of-the-session-cache", "secret_manager_service_account_credentials_path_",
		"s.SomeFieldOfAStructWithALongName", "hf_hub_download", "npm_package_config_registry_authentication_tok", "dapi_client_configuration_defaults_and_overrides",
		"SKU0123456789012345678901234567890", "12345:Appendix", "1/23456789012345:deadbeef", "api-00000000-0000-0000-0000-000000000000",
		"0123456789abcdef0123456789abcdef-used", "pat-na1-", "secret-token:", "v1.0-rc1-0123456789abcdef", "sha256~", "1000.5", "AAAAAAAAAAAAAAAAAAAAAA",
		"xoxb-your-token-here", "xoxb-not-a-real-token-this-will-not-work", "dop_v1_0000000000000000000000000000000000000000000000000000000000000000",
		// The middle of something longer.
		"myghp_" + "16C7e42F292c6912E7710c838347Ae178B4a", "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a_backup", "/assets/AKIA" + "7QWERTY9STOGAS12345.png",
	} {
		if found := vendorTokens(source); found != nil {
			t.Errorf("%q holds %q", source, found)
		}
	}
}
