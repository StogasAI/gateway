package redaction

import (
	"bytes"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// tokenFormats lists the keys and tokens that have a form of their own, by the service that gives them
// out. {a40} stands for 40 characters of the class a, {a24-99} for 24 to 99 of them, and {a40+} for 40 or
// more, because services make their tokens longer over time. Other names can start like the formats after
// a !, so their characters must not make words.
var tokenFormats = map[string]string{
	"1Password":          "ops_eyJ{b200+} A3-{u6}-{u11}-{u5}-{u5}-{u5} A3-{u6}-{u6}-{u5}-{u5}-{u5}-{u5}",
	"Adafruit":           "aio_{a28}",
	"Adobe":              "p8e-{a32}",
	"age":                "AGE-SECRET-KEY-{q50+} AGE-SECRET-KEY-PQ-{q50+}",
	"Airtable":           "pat{a14}.{h64}",
	"Aiven":              "!AVNS_{w16+}",
	"Alibaba Cloud":      "!LTAI{a12-24}",
	"Amazon":             "AKIA{u16} ASIA{u16} ABIA{u16} ACCA{u16} A3T{u17} ABSK{b100+} bedrock-api-key-{b40+} FwoGZXIvYXdz{b80+} IQoJb3JpZ2lu{b80+} AQoDYXdz{b80+} amzn1.oa2-cs.v1.{h64} amzn.mws.{h8}-{h4}-{h4}-{h4}-{h12}",
	"Anthropic":          "sk-ant-{w24+}",
	"Anyscale":           "!esecret_{a20+}",
	"Apify":              "!apify_{w36+}",
	"Asaas":              "aact_{b60+}",
	"Asana":              "{d1-2}/{d13-20}:{h32} {d1-2}/{d13-20}/{d13-20}:{h32}",
	"Atlassian":          "ATATT3{x100+} ATCTT3{x100+} ATSTT3{x100+} ATBB{a32}",
	"Axiom":              "xaat-{w36} xapt-{w36}",
	"Baidu":              "bce-v3/ALTAK-{a21}/{h40}",
	"Bitcoin":            "xprv{a107} yprv{a107} zprv{a107} tprv{a107}",
	"Bitrise":            "bitpat_{w40+} bitwat_{w40+}",
	"Block Protocol":     "b10ck5.{x60+}",
	"Braintree":          "access_token$production${a16}${h32} access_token$sandbox${a16}${h32}",
	"Brave":              "!BSA{w28}",
	"Brevo":              "xkeysib-{h64}-{a16} xsmtpsib-{h64}-{a16}",
	"Browserbase":        "!bb_live_{w20+}",
	"Buildkite":          "bkua_{a40+} !bkct_{w40+} !bkaj_{w40+}",
	"Canva":              "!cnvca{w40+}",
	"Cashfree":           "cfsk_ma_{w40+}",
	"Cerebras":           "!csk-{a40+}",
	"Cfx.re":             "!cfxk_{w24+}",
	"CircleCI":           "CCIPAT_{w60+} CCIPRJ_{w60+}",
	"ClickHouse":         "4b1d{a38}",
	"ClickUp":            "pk_{d4-12}_{u32}",
	"Clojars":            "CLOJARS_{p60}",
	"Cloudflare":         "cfk_{a40+} cfut_{a40+} cfat_{a40+} cfast_{a40+} v1.0-{h24}-{h146}",
	"CockroachDB":        "CCDB1_{w60+}",
	"Confluent":          "!cflt{b56+}",
	"Contentful":         "CFPAT-{w43}",
	"crates.io":          "!cio{a32}",
	"Cursor":             "key_{h64} crsr_{h64}",
	"Databento":          "!db-{a29}",
	"Databricks":         "dapi{h32} dapi{h32}-{d1} dose{h32}",
	"Datadog":            "!ddapp_{a34+}",
	"DataStax":           "AstraCS:{a24}:{h64}",
	"dbt":                "dbtc_{w36+} dbtu_{w36+}",
	"Defined Networking": "dnkey-{w60+}",
	"DigitalOcean":       "dop_v1_{h64} doo_v1_{h64} dor_v1_{h64}",
	"Discord": "!MT{w22-26}.{w6}.{w27-40} !Mj{w22-26}.{w6}.{w27-40} !Mz{w22-26}.{w6}.{w27-40} !ND{w22-26}.{w6}.{w27-40} !NT{w22-26}.{w6}.{w27-40} " +
		"!Nj{w22-26}.{w6}.{w27-40} !Nz{w22-26}.{w6}.{w27-40} !OD{w22-26}.{w6}.{w27-40} !OT{w22-26}.{w6}.{w27-40} " +
		"discord.com/api/webhooks/{d17-20}/{w60+} discordapp.com/api/webhooks/{d17-20}/{w60+}",
	"Docker":          "dckr_pat_{w20+} dckr_oat_{w20+} SWMTKN-1-{p50}-{p25} SWMKEY-1-{b43}",
	"Doppler":         "dp.pt.{a43+} !dp.st.{x40+} dp.ct.{a40+} dp.sa.{a40+} dp.scim.{a40+} dp.audit.{a40+}",
	"Dropbox":         "!sl.{x130+}",
	"Duffel":          "duffel_live_{x43} duffel_test_{x43}",
	"Dynatrace":       "dt0c01.{a24}.{a64} dt0s01.{a8-24}.{a64} dt0s02.{a8-24}.{a64} dt0s03.{a8-24}.{a64}",
	"E2B":             "e2b_{h40}",
	"EasyPost":        "EZAK{a54} EZTK{a54}",
	"Elastic":         "!essu_{b60+}",
	"ElevenLabs":      "sk_{h48}",
	"Figma":           "figd_{w36+} !figo_{w36+} !figu_{w36+}",
	"Firebase":        "AAAA{w7}:APA91b{w130+}",
	"Firecrawl":       "fc-{h32}",
	"Fireworks":       "!fw_{a22+}",
	"Flutterwave":     "FLWSECK-{w30+} FLWSECK_TEST-{w12+}",
	"Fly.io":          "fo1_{w43} fm1a_{b100+} fm1r_{b100+} fm2_{b100+}",
	"Frame.io":        "fio-u-{x64}",
	"GitHub":          "ghp_{a36+} gho_{a36+} ghu_{a36+} ghs_{x36+} ghr_{a36+} github_pat_{a22}_{a59+}",
	"GitLab":          "!glpat-{x20+} glagent-{x50+} gloas-{x64+} !gldt-{x20+} !glft-{x20+} !glffct-{x20+} !glimt-{x20+} !glrt-{x20+} !glrtr-{x20+} !glsoat-{x20+} !glptt-{x20+} !glcbt-{x20+} !glwt-{x20+} !GR1348941{w20}",
	"GoCardless":      "!live_{w40} !sandbox_{w40}",
	"Google":          "AIza{w35} !ya29.{x20+} GOCSPX-{w28} AQ.Ab8R{w40+} !AQ.{w40+} 1//0{w40+} GOOG1E{u50+}",
	"Grafana":         "glsa_{a32}_{h8} glc_{b32+} eyJrIjoi{b60+}",
	"Groq":            "!gsk_{a40+}",
	"Harness":         "pat.{w22}.{a24}.{a20} sat.{w22}.{a24}.{a20}",
	"HashiCorp":       "hvs.{w24+} hvb.{w24+} hvr.{w24+} !s.{a24} {a14}.atlasv1.{x60-70}",
	"hCaptcha":        "ES_{h32}",
	"Heroku":          "HRKU-{w36+}",
	"Honeycomb":       "hcaik_{a50+}",
	"HubSpot":         "pat-{p3}-{h8}-{h4}-{h4}-{h4}-{h12}",
	"Hugging Face":    "hf_{a34+} hf_oauth_{x40+} api_org_{a34+}",
	"Infracost":       "ico-{a32}",
	"Inngest":         "signkey-prod-{h64} signkey-test-{h32+}",
	"Intercom":        "dG9rO{b50+}",
	"Intra 42":        "s-s4t2ud-{h64} s-s4t2af-{h64}",
	"Ionic":           "!ion_{a42}",
	"JetBrains":       "!perm:{x40+} !perm-{x40+}",
	"JFrog":           "AKCp{a69} cmVmd{a59}",
	"Jina":            "jina_{w40+}",
	"Kaggle":          "KGAT_{h32}",
	"Lambda":          "!secret_{x50+}",
	"LangSmith":       "lsv2_{w40+}",
	"LaunchDarkly":    "sdk-{h8}-{h4}-{h4}-{h4}-{h12} api-{h8}-{h4}-{h4}-{h4}-{h12}",
	"Lichess":         "!lip_{a20} !lio_{a20}",
	"Linear":          "lin_api_{a40+} lin_oauth_{a40+}",
	"LiteLLM":         "!sk-{w22}",
	"Lob":             "live_{h35} test_{h35}",
	"Mailchimp":       "{h32}-us{d1-2} !md-{w22}",
	"MailerSend":      "mlsn.{h64}",
	"Mailgun":         "key-{h32}",
	"Make":            "hook.eu1.make.com/{p28+} hook.eu2.make.com/{p28+} hook.us1.make.com/{p28+} hook.us2.make.com/{p28+}",
	"Mapbox":          "sk.eyJ{x60+}",
	"MaxMind":         "{a6}_{a29}_mmk",
	"Mem0":            "!m0-{a40}",
	"Meta":            "!EAA{a80+} !IGQ{w80+} !IGA{w80+} {d15-16}|{w27-40}",
	"Microsoft":       "{e3}{d1}Q~{e31-34} {a52}JQQJ9{a27-30} {a76}AZDO{a4} {b76}+ASt{b8} {b76}ACDb{b8} {b76}+ABa{b8} {b33}+ASb{b7} {b33}+AEh{b7} {b33}AIoT{b7} {b42}+ACR{b6} {a33}AzCa{x7} {a42}AzSe{a6} {w44}AzFu{x8} webhook.office.com/webhookb2/{r80+}",
	"Midtrans":        "Mid-server-{w24} SB-Mid-server-{w24}",
	"Modal":           "!ak-{a22} !as-{a22}",
	"Mollie":          "!live_{a30} !test_{a30}",
	"MongoDB":         "mdb_sa_sk_{w36+}",
	"Neon":            "napi_{a40+}",
	"Netlify":         "nfp_{a36+} !nfc_{a36+} !nfo_{a36+} !nfu_{a36+} !nfb_{a36+}",
	"New Relic":       "NRAK-{u27} NRII-{w32} {p36}NRAL",
	"Nostr":           "nsec1{p58}",
	"Notion":          "ntn_{a40+} !secret_{a43}",
	"npm":             "npm_{a36+}",
	"NuGet":           "!oy2{p43}",
	"NVIDIA":          "nvapi-{w40+}",
	"Octopus":         "!API-{u26}",
	"Onfido":          "!api_live.{x40+} !api_sandbox.{x40+}",
	"Open VSX":        "ovsxp_{w36} ovsxat_{w36}",
	"OpenAI":          "sk-proj-{w40+} sk-svcacct-{w40+} sk-admin-{w40+} !sk-{w32+}",
	"OpenShift":       "sha256~{w43}",
	"Paddle":          "pdl_live_{w40+} pdl_sdbx_{w40+}",
	"PagerDuty":       "pdus+{b24+} pdeu+{b24+}",
	"Pangea":          "!pts_{p32}",
	"Perplexity":      "pplx-{a40+}",
	"Persona":         "!persona_production_{w24+} !persona_sandbox_{w24+}",
	"Pinecone":        "pcsk_{w40+}",
	"Pinterest":       "!pina_{w60+} !pinr_{w60+}",
	"Plaid":           "access-production-{h8}-{h4}-{h4}-{h4}-{h12} access-sandbox-{h8}-{h4}-{h4}-{h4}-{h12}",
	"PlanetScale":     "pscale_tkn_{x32+} pscale_oauth_{x32+} pscale_pw_{x32+}",
	"Planning Center": "pco_app_{a60+} pco_tok_{a60+} pco_pat_{a60+}",
	"Polar":           "polar_pat_{w40+} polar_oat_{w40+}",
	"PostHog":         "phx_{a36+} phs_{a36+} pha_{a36+} phr_{a36+}",
	"Postman":         "PMAK-{h24}-{h34} PMAT-{u26}",
	"Prefect":         "pnu_{a36} pnb_{a36}",
	"Pulumi":          "pul-{h40}",
	"Pydantic":        "pylf_v{d1}_{w40+} !paig_{w32+}",
	"PyPI":            "pypi-AgE{w50+}",
	"Ramp":            "ramp_sec_{w40+}",
	"Raycast":         "rca_{h64}",
	"ReadMe":          "rdme_{a64+}",
	"Render":          "!rnd_{a24+}",
	"Replicate":       "r8_{a37+}",
	"Resend":          "!re_{a8}_{a20+}",
	"Rootly":          "rootly_{h64}",
	"RubyGems":        "rubygems_{h48}",
	"RunPod":          "!rpa_{a40+}",
	"Salesforce":      "00D{a12-15}!{x60+}",
	"Samsara":         "samsara_api_{a30+}",
	"Scaleway":        "!SCW{u17}",
	"Scalingo":        "tk-us-{w48}",
	"Segment":         "sgp_{w40+}",
	"SendGrid":        "SG.{w16-32}.{w32-64}",
	"Sentry":          "sntryu_{h64} sntrys_{b80+}",
	"SettleMint":      "!sm_aat_{a16} !sm_pat_{a16} !sm_sat_{a16}",
	"Shippo":          "shippo_live_{h40} shippo_test_{h40}",
	"Shopify":         "shpat_{h32} shpca_{h32} shppa_{h32} shpss_{h32} shptka_{h32} shpua_{h32}",
	"Slack": "!xoxb-{w20+} !xoxp-{w20+} !xoxa-{w16+} !xoxr-{w16+} !xoxs-{w20+} !xoxc-{w20+} !xoxe-{w20+} !xoxd-{r40+} xoxe.xoxb-{w20+} xoxe.xoxp-{w20+} xapp-{d1}-{u8+}-{d8+}-{p16+} !xwfp-{w20+} " +
		"!hooks.slack.com/services/T{u8+}/B{u8+}/{a20+} !hooks.slack.com/workflows/{r30+} !hooks.slack.com/triggers/{r30+}",
	"Snyk":             "snyk_uat.{x40+} snyk_sat.{x40+}",
	"SonarQube":        "squ_{h40} sqp_{h40} sqa_{h40}",
	"Square":           "sq0atp-{w22} sq0csp-{w43} !EAAA{w60}",
	"Statsig":          "!secret-{a40+}",
	"Stogas":           "sk_stogas_v1_{w144}",
	"Stripe":           "sk_live_{a16+} sk_test_{a16+} rk_live_{a16+} rk_test_{a16+} !sk_prod_{a16+} !rk_prod_{a16+} whsec_{b24+}",
	"Stytch":           "secret-live-{b36+} secret-test-{b36+}",
	"Supabase":         "sbp_{a40+} !sbp_oauth_{a40+} sb_secret_{w20+}",
	"Tailscale":        "!tskey-{w20+}",
	"Tavily":           "!tvly-{w32+}",
	"Telegram":         "{d5-16}:A{w34}",
	"Telnyx":           "!KEY0{w50+}",
	"Tencent":          "!AKID{a32+}",
	"Together AI":      "tgp_v1_{w40+}",
	"Trigger.dev":      "!tr_dev_{a20+} !tr_prod_{a20+} !tr_pat_{a36+}",
	"Twilio":           "SK{h32}",
	"Typeform":         "tfp_{x44+}",
	"Unkey":            "!unkey_{a22+}",
	"Val Town":         "vtwn_{a30+}",
	"Vercel":           "vcp_{a24+} vci_{a24+} vca_{a24+} vcr_{a24+} vck_{a24+} vercel_blob_rw_{w40+}",
	"VolcEngine":       "!AKLT{b40+}",
	"Voyage":           "!pa-{w43}",
	"WakaTime":         "waka_{h8}-{h4}-{h4}-{h4}-{h12} waka_sec_{a40+} waka_tok_{a40+}",
	"Weights & Biases": "wandb_v1_{w40+}",
	"xAI":              "xai-{a40+} xai-token-{a40+}",
	"Xata":             "!xau_{a30+}",
	"Yandex":           "!AQVN{w35+} !y0_{w50+} !t1.{w60-512}.{w80-90}",
	"Zapier":           "hooks.zapier.com/hooks/catch/{d5-12}/{p6-12}",
	"ZenHub":           "zh_{h64}",
	"Zoho":             "1000.{h32}.{h32}",
	"Zuplo":            "zpka_{a32}_{h8}",
	"Deno":             "ddp_{a36} ddo_{a36}",
	"Pyx":              "sk-pyx-{a45+}",
	// A token that says what it is (RFC 8959).
	"any service": "secret-token:{e16+}",
}

// tokenClasses are the sets of characters that a format names with a letter.
var tokenClasses = [...]struct {
	name  byte
	holds *[256]bool
}{
	{'a', byteSet(isASCIIAlphanumeric)},
	{'b', wordCharacters("+/=")}, // base64
	{'d', byteSet(isASCIIDigit)},
	{'e', wordCharacters(".~%")}, // a part of a web address
	{'h', byteSet(isJSONHex)},
	{'p', byteSet(func(character byte) bool { return isASCIIDigit(character) || character >= 'a' && character <= 'z' })},
	{'q', byteSet(func(character byte) bool { // bech32 and the 1 before it
		return strings.IndexByte("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L1", character) >= 0
	})},
	{'r', wordCharacters("./%+@")}, // the path of a web address
	{'u', byteSet(func(character byte) bool { return isASCIIDigit(character) || isASCIIUpper(character) })},
	{'w', wordCharacters("")},
	{'x', wordCharacters(".=")}, // parts of base64 with dots between them
}

// wordCharacters is the set of letters, digits, hyphens, underscores and the characters of more.
func wordCharacters(more string) *[256]bool {
	return byteSet(func(character byte) bool {
		return isIdentifierByte(character) || character == '-' || strings.IndexByte(more, character) >= 0
	})
}

// tokenFormat is one entry of tokenFormats.
type tokenFormat struct {
	parts []tokenPart
	// random reports that the characters of the token must not make words.
	random bool
	// marker is the literal that a token is found by, and lead the number of characters before it.
	marker []byte
	lead   int
}

// tokenPart is a literal text, or least to most characters of a class.
type tokenPart struct {
	literal     string
	class       int
	least, most int
}

// longestToken is the length of the longest part that has no limit of its own.
const longestToken = 4096

func parseTokenFormat(text string) *tokenFormat {
	format := &tokenFormat{random: text[0] == '!'}
	for text = strings.TrimPrefix(text, "!"); text != ""; {
		literal, rest, classes := strings.Cut(text, "{")
		if literal != "" {
			format.parts = append(format.parts, tokenPart{literal: literal})
		}
		if !classes {
			break
		}
		var written string
		written, text, _ = strings.Cut(rest, "}")
		part := tokenPart{class: -1}
		for class := range tokenClasses {
			if tokenClasses[class].name == written[0] {
				part.class = class
			}
		}
		least, most, ranged := strings.Cut(strings.TrimSuffix(written[1:], "+"), "-")
		part.least, _ = strconv.Atoi(least)
		part.most = part.least
		if ranged {
			part.most, _ = strconv.Atoi(most)
		} else if strings.HasSuffix(written, "+") {
			part.most = longestToken
		}
		format.parts = append(format.parts, part)
	}
	// A longer literal is rarer in other text.
	lead := 0
	for _, part := range format.parts {
		if part.literal != "" && len(part.literal) > len(format.marker) {
			format.marker, format.lead = []byte(part.literal), lead
		}
		if part.least != part.most {
			break
		}
		lead += len(part.literal) + part.least
	}
	return format
}

// The formats by how a token is found: by the two characters that it starts with, by a number at its
// start, or by the marker in the middle of it.
var tokensByStart, tokensByNumber, tokensByMarker = func() (byStart [1 << 14][]*tokenFormat, byNumber, byMarker []*tokenFormat) {
	for _, service := range slices.Sorted(maps.Keys(tokenFormats)) {
		for text := range strings.FieldsSeq(tokenFormats[service]) {
			format := parseTokenFormat(text)
			switch first := format.parts[0]; {
			case first.literal != "":
				start := tokenStart(first.literal[0], first.literal[1])
				byStart[start] = append(byStart[start], format)
			case first.least != first.most:
				byNumber = append(byNumber, format)
			default:
				byMarker = append(byMarker, format)
			}
		}
	}
	return byStart, byNumber, byMarker
}()

// tokenStart is the index of two ASCII characters.
func tokenStart(first, second byte) int { return int(first&0x7f)<<7 | int(second&0x7f) }

// tokenScanner finds tokens in one text.
type tokenScanner struct {
	text  []byte
	found *matchList
	// runs holds the last run of characters of each class. Many tokens can start in one run, so its end
	// is looked for once.
	runs [len(tokenClasses)]struct{ start, end int }
}

func scanVendorTokens(text []byte, found *matchList) {
	scanner := tokenScanner{text: text, found: found}
	last := 0 // where the last token ended
	for start := range wordStarts(text, wordOrUnderscoreBytes) {
		if start < last || start+1 == len(text) {
			continue
		}
		for _, format := range tokensByStart[tokenStart(text[start], text[start+1])] {
			last = max(last, scanner.add(format, start))
		}
		if isASCIIDigit(text[start]) {
			for _, format := range tokensByNumber {
				last = max(last, scanner.add(format, start))
			}
		}
	}
	for _, format := range tokensByMarker {
		for position := format.lead; position < len(text); {
			next := bytes.Index(text[position:], format.marker)
			if next < 0 {
				break
			}
			start := position + next - format.lead
			position += next + 1
			if !wordBoundaryBefore(text, start) || start > 0 && text[start-1] != '=' && !afterEscape(text, start) && tokenClasses[format.parts[0].class].holds[text[start-1]] {
				// The middle of something longer. An equals sign ends base64 and starts none, as in AccountKey=….
				continue
			}
			position = max(position, scanner.add(format, start)+format.lead)
		}
	}
}

// add adds the token of a format at start, and returns where it ends, or 0 when there is none.
func (s *tokenScanner) add(format *tokenFormat, start int) int {
	end := s.end(format, start)
	if end > 0 {
		s.found.add(start, end, EntityVendorToken, 98)
	}
	return end
}

func (s *tokenScanner) end(format *tokenFormat, start int) int {
	at, body, last, class := start, -1, start, 0
	for index, part := range format.parts {
		if part.literal != "" {
			if !bytes.HasPrefix(s.text[at:], []byte(part.literal)) {
				return 0
			}
			at += len(part.literal)
			continue
		}
		if body < 0 {
			body = at
		}
		end := s.runEnd(part.class, at)
		if part.least == part.most {
			end = min(end, at+part.least)
		} else if index == len(format.parts)-1 {
			// The full stop of a sentence is no part of it.
			for end > at && s.text[end-1] == '.' {
				end--
			}
		}
		if end-at < part.least || end-at > part.most {
			return 0
		}
		at, last, class = end, at, part.class
	}
	if at < len(s.text) && (isIdentifierByte(s.text[at]) || s.text[at] != '.' && tokenClasses[class].holds[s.text[at]]) {
		return 0
	}
	// The start of a token tells as much as all of it, and hostile text can repeat the start of one.
	const longestSample = 64
	sample := s.text[body:min(at, body+longestSample)]
	if !hasSecretDiversity(sample, min(16, len(sample))) || maskedValue(s.text[last:at]) ||
		format.random && (!looksRandomSecret(sample, 0) || madeOfWords(sample)) || knownPublicSecret(s.text[start:at]) {
		return 0
	}
	return at
}

// runEnd returns where the characters of a class end that start at at.
func (s *tokenScanner) runEnd(class, at int) int {
	run := &s.runs[class]
	if at < run.start || at >= run.end {
		run.start, run.end = at, at
		for holds := tokenClasses[class].holds; run.end < len(s.text) && holds[s.text[run.end]]; {
			run.end++
		}
	}
	return run.end
}
