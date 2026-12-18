package redaction

import (
	"testing"
	"time"
)

func TestEveryEntityHasAStableTypedPlaceholder(t *testing.T) {
	t.Parallel()
	expected := map[Entity]string{
		EntityEmail:                       "<EMAIL_ADDRESS>",
		EntityPhone:                       "<PHONE_NUMBER>",
		EntityIPAddress:                   "<IP_ADDRESS>",
		EntityPaymentCard:                 "<PAYMENT_CARD>",
		EntityIBAN:                        "<IBAN>",
		EntityUSSSN:                       "<US_SSN>",
		EntityUSITIN:                      "<US_ITIN>",
		EntityUSRoutingNumber:             "<US_ROUTING_NUMBER>",
		EntityUKNHS:                       "<UK_NHS_NUMBER>",
		EntityUKNINO:                      "<UK_NATIONAL_INSURANCE_NUMBER>",
		EntityCanadaSIN:                   "<CA_SOCIAL_INSURANCE_NUMBER>",
		EntityAustraliaTFN:                "<AU_TAX_FILE_NUMBER>",
		EntityAustraliaABN:                "<AU_BUSINESS_NUMBER>",
		EntityAustraliaACN:                "<AU_COMPANY_NUMBER>",
		EntityAustraliaMedicare:           "<AU_MEDICARE_NUMBER>",
		EntityIndiaAadhaar:                "<IN_AADHAAR_NUMBER>",
		EntityBrazilCPF:                   "<BR_CPF>",
		EntityBrazilCNPJ:                  "<BR_CNPJ>",
		EntitySpainDNI:                    "<ES_NATIONAL_ID>",
		EntityItalyFiscalCode:             "<IT_FISCAL_CODE>",
		EntityPolandPESEL:                 "<PL_PESEL>",
		EntityKoreaRRN:                    "<KR_RESIDENT_NUMBER>",
		EntityFinlandPersonalID:           "<FI_PERSONAL_ID>",
		EntityThailandNationalID:          "<TH_NATIONAL_ID>",
		EntitySingaporeNationalID:         "<SG_NATIONAL_ID>",
		EntityChinaResidentID:             "<CN_RESIDENT_ID>",
		EntityIsraelNationalID:            "<IL_NATIONAL_ID>",
		EntitySouthAfricaID:               "<ZA_NATIONAL_ID>",
		EntityTurkeyNationalID:            "<TR_NATIONAL_ID>",
		EntityGermanyTaxID:                "<DE_TAX_ID>",
		EntitySwedenPersonalID:            "<SE_PERSONAL_ID>",
		EntityUSNPI:                       "<US_NPI>",
		EntityKoreaBusinessNumber:         "<KR_BUSINESS_REGISTRATION_NUMBER>",
		EntityItalyVAT:                    "<IT_VAT_NUMBER>",
		EntityNigeriaNIN:                  "<NG_NATIONAL_ID>",
		EntityUSMedicareID:                "<US_MEDICARE_ID>",
		EntityGermanyHealthInsurance:      "<DE_HEALTH_INSURANCE_ID>",
		EntityGermanySocialSecurity:       "<DE_SOCIAL_SECURITY_NUMBER>",
		EntityPassport:                    "<PASSPORT_NUMBER>",
		EntityDriverLicense:               "<DRIVER_LICENSE_NUMBER>",
		EntityIDCard:                      "<ID_CARD_NUMBER>",
		EntityIndiaPAN:                    "<IN_PERMANENT_ACCOUNT_NUMBER>",
		EntityIndiaVoterID:                "<IN_VOTER_ID>",
		EntitySingaporeUEN:                "<SG_UNIQUE_ENTITY_NUMBER>",
		EntityUKUTR:                       "<UK_TAXPAYER_REFERENCE>",
		EntityUSDEA:                       "<US_DEA_NUMBER>",
		EntityBankAccount:                 "<BANK_ACCOUNT_NUMBER>",
		EntitySWIFTCode:                   "<SWIFT_CODE>",
		EntityCryptoAddress:               "<CRYPTO_ADDRESS>",
		EntityCardSecurityCode:            "<CARD_SECURITY_CODE>",
		EntityMACAddress:                  "<MAC_ADDRESS>",
		EntityTaxNumber:                   "<TAX_NUMBER>",
		EntityHealthRecordNumber:          "<HEALTH_RECORD_NUMBER>",
		EntityLicensePlate:                "<LICENSE_PLATE>",
		EntityVehicleIdentificationNumber: "<VEHICLE_IDENTIFICATION_NUMBER>",
		EntityCompanyRegistrationNumber:   "<COMPANY_REGISTRATION_NUMBER>",
		EntityGermanyPhysicianNumber:      "<DE_PHYSICIAN_NUMBER>",
		EntityGermanyPracticeNumber:       "<DE_PRACTICE_NUMBER>",
		EntityPrivateKey:                  "<PRIVATE_KEY>",
		EntityVendorToken:                 "<VENDOR_TOKEN>",
		EntityJSONWebToken:                "<JSON_WEB_TOKEN>",
		EntityCredential:                  "<CREDENTIAL>",
		EntityDatabaseCredential:          "<DATABASE_URL>",
		EntityHiddenCharacters:            "<HIDDEN_CHARACTERS>",
	}
	if len(expected) != int(lastBuiltInEntity) {
		t.Fatalf("entity inventory has %d entries, enum has %d", len(expected), lastBuiltInEntity)
	}
	seen := make(map[string]Entity, len(expected))
	for entity := EntityEmail; entity <= lastBuiltInEntity; entity++ {
		want, ok := expected[entity]
		if !ok {
			t.Fatalf("entity %d is absent from the inventory", entity)
		}
		if got := placeholder(entity); got != want {
			t.Errorf("entity %d placeholder = %q, want %q", entity, got, want)
		}
		if previous, duplicate := seen[want]; duplicate {
			t.Errorf("entities %d and %d share placeholder %q", previous, entity, want)
		}
		seen[want] = entity
		out, changed, err := newTestRedactor().redactBytes([]byte(want))
		if err != nil || changed || string(out) != want {
			t.Errorf("placeholder %q was not idempotent: output=%q changed=%t err=%v", want, out, changed, err)
		}
	}
	if custom := placeholder(entityCustom); custom != "<CUSTOM_PII>" {
		t.Fatalf("custom placeholder = %q", custom)
	} else if _, duplicate := seen[custom]; duplicate {
		t.Fatalf("custom placeholder %q duplicates a built-in placeholder", custom)
	}
}

func TestScannerMasksCoverEveryBuiltInEntityOnce(t *testing.T) {
	t.Parallel()
	groups := []entityMask{
		maskOf(EntityEmail),
		maskOf(EntityIPAddress),
		maskOf(EntityMACAddress),
		secretEntityMask,
		structuredNumberEntityMask,
		structuredIdentifierEntityMask,
		maskOf(EntityHiddenCharacters),
	}
	var covered entityMask
	for index, group := range groups {
		if overlap := covered & group; overlap != 0 {
			t.Fatalf("scanner group %d overlaps earlier groups: %#x", index, overlap)
		}
		covered |= group
	}
	if covered != allBuiltInEntityMask {
		t.Fatalf("scanner coverage = %#x, want %#x", covered, allBuiltInEntityMask)
	}
	if lastBuiltInEntity > 64 {
		t.Fatalf("entity mask cannot represent entity %d", lastBuiltInEntity)
	}
}

func TestSummaryReportsBoundedPluginDuration(t *testing.T) {
	t.Parallel()
	redactor := &Redactor{policy: testDetectorPolicy, items: 2, duration: 1_234*time.Microsecond + 999*time.Nanosecond}
	if summary := redactor.Summary(); summary.ItemsRedacted != 2 || summary.DurationUS != 1_234 {
		t.Fatalf("summary = %#v", summary)
	}
	redactor.duration = (time.Duration(^uint32(0)) + 1) * time.Microsecond
	if summary := redactor.Summary(); summary.DurationUS != ^uint32(0) {
		t.Fatalf("saturated summary = %#v", summary)
	}
}
