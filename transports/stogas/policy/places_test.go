package policy

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/location"
)

// The tests check policies as Control saves them, against the places and companies of the catalog
// that its policy compiler embeds.
func TestMain(m *testing.M) {
	data, err := os.ReadFile("../../cmd/stogas-policy-wasm/places.json")
	if err != nil {
		panic(err)
	}
	known, err := location.Decode(data)
	if err != nil {
		panic(err)
	}
	CheckPlaces(known)
	data, err = os.ReadFile("../../cmd/stogas-policy-wasm/companies.json")
	if err != nil {
		panic(err)
	}
	var listed map[string]json.RawMessage
	if err := json.Unmarshal(data, &listed); err != nil {
		panic(err)
	}
	CheckCompanies(slices.Collect(maps.Keys(listed)))
	os.Exit(m.Run())
}

func TestSavedCompaniesAreCatalogCompanies(t *testing.T) {
	const listed = "Use a company that the catalog lists, such as 'anthropic', or 'unknown'"
	for source, want := range map[string]string{
		`deployment.hosting == "aws"`:                                          "deployment.hosting is never 'aws'. " + listed,
		`provider.companyId == "Anthropic"`:                                    "provider.companyId is never 'Anthropic'. Use 'anthropic'",
		`deployment.companies.all(company, company in ["anthropic", "azure"])`: "deployment.companies is never 'azure'. " + listed,
		`"google-cloud" in deployment.dataHandling.sharedWith`:                 "deployment.dataHandling.sharedWith is never 'google-cloud'. " + listed,
	} {
		if _, err := compileCEL(source); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", source, err, want)
		}
	}
	for _, source := range []string{
		`deployment.hosting == provider.companyId`,
		`deployment.hosting in ["amazon", "anthropic", "unknown"]`,
		`author.companyId == "google"`,
		`deployment.companies.all(company, company in ["anthropic", "microsoft"])`,
		`deployment.dataHandling.sharedWith.size() == 0`,
	} {
		if _, err := compileCEL(source); err != nil {
			t.Errorf("%s: %v", source, err)
		}
	}
	// The gateway checks only an ID's form, since its catalog can list companies that the compiler
	// that saved a policy did not.
	saved := companies
	CheckCompanies(nil)
	defer func() { companies = saved }()
	if _, err := compileCEL(`deployment.hosting == "a-new-company"`); err != nil {
		t.Fatal(err)
	}
	if _, err := compileCEL(`deployment.hosting == "A New Company"`); err == nil {
		t.Fatal("accepted a company ID of another form")
	}
}

func TestSavedCertificationsAreKnown(t *testing.T) {
	for _, source := range []string{
		`"soc-2" in deployment.dataHandling.certifications`,
		`deployment.dataHandling.certifications.exists(c, c == "SOC2-TYPE2")`,
	} {
		if _, err := compileCEL(source); err == nil || !strings.Contains(err.Error(), "'soc2-type2'") {
			t.Errorf("%s: error = %v", source, err)
		}
	}
	for _, source := range []string{
		`"soc2-type2" in deployment.dataHandling.certifications && "iso-27001" in deployment.dataHandling.certifications`,
		`["fedramp-high", "dod-il5"].all(c, c in deployment.dataHandling.certifications)`,
		`deployment.dataHandling.certifications.size() > 0`,
	} {
		if _, err := compileCEL(source); err != nil {
			t.Errorf("%s: %v", source, err)
		}
	}
}

func TestSavedLocationsAreCatalogPlaces(t *testing.T) {
	for source, message := range map[string]string{
		`deployment.dataHandling.processingLocation == "EU"`:             "processingLocation is never 'EU'. Use 'eu'",
		`deployment.dataHandling.storageLocation in ["eu", "us"]`:        "storageLocation is never 'us'. Use 'US'",
		`"Europe" in deployment.dataHandling.processingWithin`:           "processingWithin is never 'Europe'. Use 'europe'",
		`deployment.dataHandling.processingLocation == "mars"`:           "is never 'mars'. Use a location that the catalog lists",
		`deployment.dataHandling.processingLocation == "none"`:           "is never 'none'. Use a location that the catalog lists",
		`author.headquarteredCountry == "EU"`:                            "is never 'EU'. Use an uppercase ISO country code",
		`provider.headquarteredCountry != "cn"`:                          "headquarteredCountry is never 'cn'. Use 'CN'",
		`provider.headquarteredCountry == "unknown"`:                     "is never 'unknown'. Use an uppercase ISO country code",
		`deployment.dataHandling.storageWithin.exists(p, p == "Europe")`: "storageWithin is never 'Europe'. Use 'europe'",
		// A Region goes by its cloud's own name for it, without the cloud.
		`deployment.upstream.inferenceGeo == "EU"`:                "inferenceGeo is never 'EU'. Use 'eu'",
		`deployment.upstream.inferenceGeo in ["eu", "eu-west-9"]`: "inferenceGeo is never 'eu-west-9'. Use 'global', 'us', 'eu'",
		`deployment.upstream.inferenceGeo != "eu-west1"`:          "inferenceGeo is never 'eu-west1'. Use 'global', 'us', 'eu'",
		`deployment.upstream.inferenceGeo == "aws-eu-west-1"`:     "inferenceGeo is never 'aws-eu-west-1'. Use 'global', 'us', 'eu'",
	} {
		if _, err := compileCEL(source); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: error = %v, want %q", source, err, message)
		}
	}
	for _, source := range []string{
		`deployment.dataHandling.processingLocation in ["eu", "DE", "world", "unknown"]`,
		`deployment.dataHandling.storageLocation == "none"`,
		`"north-america" in deployment.dataHandling.storageWithin`,
		`author.headquarteredCountry == "US"`,
		// An author whose company no source names.
		`author.headquarteredCountry == "unknown"`,
		// A headquarters can be a country that the catalog does not list as a place.
		`provider.headquarteredCountry != "KP"`,
		`deployment.upstream.inferenceGeo in ["global", "us", "eu", "jp", "au", "in", "ca"]`,
		`deployment.upstream.inferenceGeo in ["eu-west-1", "ap-northeast-2", "us-east5", "europe-west1"]`,
	} {
		if _, err := compileCEL(source); err != nil {
			t.Errorf("%s: %v", source, err)
		}
	}
}

// The gateway checks only a location's form, since its catalog can list places that the compiler
// that saved a policy did not.
func TestGatewayChecksOnlyTheFormOfLocations(t *testing.T) {
	saved := places
	CheckPlaces(nil)
	defer CheckPlaces(saved)
	for _, source := range []string{
		`deployment.dataHandling.processingLocation in ["middle-east", "EU"]`,
		`deployment.upstream.inferenceGeo == "eu-west-9"`,
	} {
		if _, err := compileCEL(source); err != nil {
			t.Errorf("%s: %v", source, err)
		}
	}
	for _, source := range []string{
		`deployment.dataHandling.processingLocation == "none"`,
		`deployment.dataHandling.processingLocation == "Europe"`,
		`deployment.dataHandling.storageLocation == "e_u"`,
		`deployment.upstream.inferenceGeo == "EU"`,
	} {
		if _, err := compileCEL(source); err == nil {
			t.Errorf("accepted %s", source)
		}
	}
}
