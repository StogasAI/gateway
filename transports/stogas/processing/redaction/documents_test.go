package redaction

import "testing"

// requirePresetRedacts checks what one preset alone makes of each text.
func requirePresetRedacts(t *testing.T, preset Pattern, cases []struct{ input, want string }) {
	t.Helper()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{preset}})
	for _, test := range cases {
		out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.input))
		if err != nil || string(out) != test.want {
			t.Errorf("%s: %q => %q, %v; want %q", preset, test.input, out, err, test.want)
		}
	}
}

// The numbers of passports, driver's licenses and identity cards match after the label right before them.
func TestDocumentNumbersMatchAfterTheirLabel(t *testing.T) {
	t.Parallel()
	requirePresetRedacts(t, PatternNationalIdentifiers, []struct{ input, want string }{
		{"Passport No.: C01X00T47", "Passport No.: <PASSPORT_NUMBER>"},
		{`{"passport_number":"123456789"}`, `{"passport_number":"<PASSPORT_NUMBER>"}`},
		{"passportNumber: X1234567", "passportNumber: <PASSPORT_NUMBER>"},
		{"passport_id: X1234567", "passport_id: <PASSPORT_NUMBER>"},
		{"my passport number is x1234567", "my passport number is <PASSPORT_NUMBER>"},
		{"Passport: 12345678 Z, issued in Madrid", "Passport: <PASSPORT_NUMBER>, issued in Madrid"},
		{"Passport X1234567 expires soon", "Passport <PASSPORT_NUMBER> expires soon"},
		{"Passports: X1234567, Y7654321 and Z1112223", "Passports: <PASSPORT_NUMBER>, <PASSPORT_NUMBER> and <PASSPORT_NUMBER>"},
		{"name,passport\nana,X1234567\nbo,Y7654321", "name,passport\nana,<PASSPORT_NUMBER>\nbo,<PASSPORT_NUMBER>"},
		{"| Name | Passport |\n|---|---|\n| ana | X1234567 |", "| Name | Passport |\n|---|---|\n| ana | <PASSPORT_NUMBER> |"},
		{"Reisepass Nr. C01X00T47", "Reisepass Nr. <PASSPORT_NUMBER>"},
		{"护照号码：E12345678", "护照号码：<PASSPORT_NUMBER>"},
		{"Numéro de passeport : 12AB34567", "Numéro de passeport : <PASSPORT_NUMBER>"},
		{"Driver's license: S530-460-53-140-0", "Driver's license: <DRIVER_LICENSE_NUMBER>"},
		{"DL# D1234567", "DL# <DRIVER_LICENSE_NUMBER>"},
		{`{"drivers_license":"WDLABCD456DG"}`, `{"drivers_license":"<DRIVER_LICENSE_NUMBER>"}`},
		{"Driving licence number MORGA753116SM9IJ", "Driving licence number <DRIVER_LICENSE_NUMBER>"},
		{"ID card number: L01X00T47", "ID card number: <ID_CARD_NUMBER>"},
		{"Personalausweis: L01X00T47", "Personalausweis: <ID_CARD_NUMBER>"},
		{"Carte d'identité n° 123456789012", "Carte d'identité n° <ID_CARD_NUMBER>"},
		// Another field of the document, an address, or a value that no document has.
		{"Passport expiry: 2031-05-01", "Passport expiry: 2031-05-01"},
		{"passport_expiry: 20310501", "passport_expiry: 20310501"},
		{"passportIssueDate: 20190115", "passportIssueDate: 20190115"},
		{"passport_verified_at: 1700000000", "passport_verified_at: 1700000000"},
		{"Passport fee: 130000", "Passport fee: 130000"},
		{"passport photo: IMG20240115", "passport photo: IMG20240115"},
		{"Passport office phone 0207 946 0123", "Passport office phone 0207 946 0123"},
		{"https://example.com/passport/12345678", "https://example.com/passport/12345678"},
		{"Passport: 2031-05-01", "Passport: 2031-05-01"},
		{"Passport 2 of 3: X1234567", "Passport 2 of 3: X1234567"},
		{"Ref C01X00T47", "Ref C01X00T47"},
		{`"passport_id": "550e8400-e29b-41d4-a716-446655440000"`, `"passport_id": "550e8400-e29b-41d4-a716-446655440000"`},
		{"Passport: Ab1234567", "Passport: Ab1234567"},
		{"Passport: A1234", "Passport: A1234"},
		{"Passport: 000000000", "Passport: 000000000"},
		{"passport in room 12345", "passport in room 12345"},
		{"I renewed my passport last month, and our new office is at unit 123456", "I renewed my passport last month, and our new office is at unit 123456"},
	})
}

// A bank account number and a card security code have no format of their own, so only their label tells
// them.
func TestAccountNumbersAndCardCodesMatchAfterTheirLabel(t *testing.T) {
	t.Parallel()
	requirePresetRedacts(t, PatternBankIdentifiers, []struct{ input, want string }{
		{"Account number: 12345678", "Account number: <BANK_ACCOUNT_NUMBER>"},
		{"Acct # 0123-4567-89", "Acct # <BANK_ACCOUNT_NUMBER>"},
		{`{"bank_account_number":"000123456789"}`, `{"bank_account_number":"<BANK_ACCOUNT_NUMBER>"}`},
		{`{"account_number": 12345678}`, `{"account_number": <BANK_ACCOUNT_NUMBER>}`},
		{"A/C No. 1234567890", "A/C No. <BANK_ACCOUNT_NUMBER>"},
		{"Kontonummer 1234567890", "Kontonummer <BANK_ACCOUNT_NUMBER>"},
		{"Número de cuenta: 002010077777777771", "Número de cuenta: <BANK_ACCOUNT_NUMBER>"},
		{"Account numbers: 12345678 and 87654321", "Account numbers: <BANK_ACCOUNT_NUMBER> and <BANK_ACCOUNT_NUMBER>"},
		{"name,account number\nana,12345678\nbo,87654321", "name,account number\nana,<BANK_ACCOUNT_NUMBER>\nbo,<BANK_ACCOUNT_NUMBER>"},
		{"Bank account balance: 12345678", "Bank account balance: 12345678"},
		{"bank_account_id: 1234567", "bank_account_id: 1234567"},
		{"Bank account PIN: 123456", "Bank account PIN: 123456"},
		{"Account number: 12345", "Account number: 12345"},
		{"Account number: 1234567890123456789", "Account number: 1234567890123456789"},
		{"Account number: 12345678.90", "Account number: 12345678.90"},
		{"Account number: 00000000", "Account number: 00000000"},
		{"Bank account opened 2024-01-15", "Bank account opened 2024-01-15"},
		{"Routing number: 021000021", "Routing number: <US_ROUTING_NUMBER>"},
		{"SWIFT: DEUTDEFF", "SWIFT: <SWIFT_CODE>"},
		{"BIC DEUTDEFF500", "BIC <SWIFT_CODE>"},
		{"SWIFT/BIC: NWBKGB2L", "SWIFT/BIC: <SWIFT_CODE>"},
		{`{"swift_code":"CHASUS33"}`, `{"swift_code":"<SWIFT_CODE>"}`},
		{"Codice BIC: UNCRITMM", "Codice BIC: <SWIFT_CODE>"},
		{"SWIFT: deutdeff", "SWIFT: deutdeff"},
		{"SWIFT: DEUTZZFF", "SWIFT: DEUTZZFF"},
		{"SWIFT: DEUTDEF", "SWIFT: DEUTDEF"},
		{"SWIFT code: DEUTDEFF5000", "SWIFT code: DEUTDEFF5000"},
		{"our swift delivery promise", "our swift delivery promise"},
		{"DEUTDEFF", "DEUTDEFF"},
	})
	requirePresetRedacts(t, PatternCreditCardNumber, []struct{ input, want string }{
		{"CVV: 123", "CVV: <CARD_SECURITY_CODE>"},
		{"CVC2 4567", "CVC2 <CARD_SECURITY_CODE>"},
		{"Security code: 123", "Security code: <CARD_SECURITY_CODE>"},
		{"card verification value 737", "card verification value <CARD_SECURITY_CODE>"},
		{"CVV/CVC: 123", "CVV/CVC: <CARD_SECURITY_CODE>"},
		{"CVV: 12", "CVV: 12"},
		{"CVV: 12345", "CVV: 12345"},
		{"CVV 123 456", "CVV 123 456"},
		{"cvv_count: 123", "cvv_count: 123"},
	})
}

// Tax, company, vehicle and health numbers, and the national ID numbers of other countries, match after the
// label right before them, and the formats with a check of their own match alone.
func TestRegistrationNumbersMatchAfterTheirLabel(t *testing.T) {
	t.Parallel()
	requirePresetRedacts(t, PatternNationalIdentifiers, []struct{ input, want string }{
		{"VAT number: GB123456789", "VAT number: <TAX_NUMBER>"},
		{"USt-IdNr.: DE123456789", "USt-IdNr.: <TAX_NUMBER>"},
		{"Steuernummer 181/815/08155", "Steuernummer <TAX_NUMBER>"},
		{"EIN: 12-3456789", "EIN: <TAX_NUMBER>"},
		{"TIN: 123-456-789-000", "TIN: <TAX_NUMBER>"},
		{`{"ein":"12-3456789"}`, `{"ein":"<TAX_NUMBER>"}`},
		{"ein 100000er Paket", "ein 100000er Paket"},
		{"Tin can 123456 lot", "Tin can 123456 lot"},
		{"Tax reference number: 0123456789", "Tax reference number: <TAX_NUMBER>"},
		{`{"tax_id":"20-12345678-3"}`, `{"tax_id":"<TAX_NUMBER>"}`},
		{"RFC: GODE561231GR8", "RFC: <TAX_NUMBER>"},
		{"ИНН 7707083893", "ИНН <TAX_NUMBER>"},
		{"GSTIN 27AAPFU0939F1ZV", "GSTIN <TAX_NUMBER>"},
		{"27AAPFU0939F1ZV", "<TAX_NUMBER>"},
		{"07DELA12345B1DE", "<TAX_NUMBER>"},
		{"gstin: 27aapfu0939f1zv", "gstin: <TAX_NUMBER>"},
		{"27aapfu0939f1zv", "27aapfu0939f1zv"},
		{"GSTIN 27AAPFu0939F1ZV", "GSTIN 27AAPFu0939F1ZV"},
		{"27AAPFU0939F1ZO", "27AAPFU0939F1ZO"},
		{"27AAPDU0939F1ZV", "27AAPDU0939F1ZV"},
		{"VAT number: 123456.78", "VAT number: 123456.78"},
		{"Tax number 2023/24", "Tax number 2023/24"},
		{"Tax ID: 2024-01-15", "Tax ID: 2024-01-15"},
		{"tax id expiry 20310501", "tax id expiry 20310501"},
		{"Company number 01234567", "Company number <COMPANY_REGISTRATION_NUMBER>"},
		{"Org.nr 556036-0793", "Org.nr <COMPANY_REGISTRATION_NUMBER>"},
		{"CIPC 2001/123456/07", "CIPC <COMPANY_REGISTRATION_NUMBER>"},
		{"SIREN 732 829 320", "SIREN <COMPANY_REGISTRATION_NUMBER>"},
		{"Amtsgericht München HRB 123456", "Amtsgericht München <COMPANY_REGISTRATION_NUMBER>"},
		{"HRA98765", "<COMPANY_REGISTRATION_NUMBER>"},
		{"HRB", "HRB"},
		{"HRB 1234567", "HRB 1234567"},
		{"HRC 12345", "HRC 12345"},
		{"HRB 123.45", "HRB 123.45"},
		{"License plate: B-MW 1234", "License plate: <LICENSE_PLATE>"},
		{"Kennzeichen: M-AB 123", "Kennzeichen: <LICENSE_PLATE>"},
		{"Number plate: AB12 CDE", "Number plate: <LICENSE_PLATE>"},
		{"plate number 7ABC123", "plate number <LICENSE_PLATE>"},
		{"My rego is abc123", "My rego is <LICENSE_PLATE>"},
		{"Plaque d'immatriculation : AB-123-CD", "Plaque d'immatriculation : <LICENSE_PLATE>"},
		{"License plate: MH 12 AB 1234", "License plate: <LICENSE_PLATE>"},
		{`{"license_plate":"ABC1234"}`, `{"license_plate":"<LICENSE_PLATE>"}`},
		{"License plate: AB12 CDE expires", "License plate: <LICENSE_PLATE> expires"},
		{"License plate: in 2024", "License plate: in 2024"},
		{"License plate fee 12345", "License plate fee 12345"},
		{"License plate: ABCDE 123", "License plate: ABCDE 123"},
		{"Plate number: 2024-01-15", "Plate number: 2024-01-15"},
		{"VIN 1HGCM82633A004352", "VIN <VEHICLE_IDENTIFICATION_NUMBER>"},
		{"Fahrgestellnummer: WVWZZZ1JZXW000001", "Fahrgestellnummer: <VEHICLE_IDENTIFICATION_NUMBER>"},
		{"vin: 1hgcm82633a004352", "vin: <VEHICLE_IDENTIFICATION_NUMBER>"},
		{"vin rouge 2019", "vin rouge 2019"},
		{"BSN 123456782", "BSN <ID_CARD_NUMBER>"},
		{"CURP: GODE561231HDFRRN09", "CURP: <ID_CARD_NUMBER>"},
		{"Numéro de sécurité sociale : 1 85 05 78 006 084 36", "Numéro de sécurité sociale : <ID_CARD_NUMBER>"},
		{"UMID 0028-1215160-9", "UMID <ID_CARD_NUMBER>"},
		{"MORGA753116SM9IJ", "<DRIVER_LICENSE_NUMBER>"},
		{"LI999801158A99AB", "<DRIVER_LICENSE_NUMBER>"},
		{"SMITH756123JD9XY", "<DRIVER_LICENSE_NUMBER>"},
		{"MORGA713116SM9IJ", "MORGA713116SM9IJ"},
		{"MORG9A53116SM9IJ", "MORG9A53116SM9IJ"},
		{"morga753116sm9ij", "morga753116sm9ij"},
	})
	requirePresetRedacts(t, PatternHealthIdentifiers, []struct{ input, want string }{
		{"MRN: 00123456", "MRN: <HEALTH_RECORD_NUMBER>"},
		{"Member ID XYZ123456789", "Member ID <HEALTH_RECORD_NUMBER>"},
		{"Rx# 1234567", "Rx# <HEALTH_RECORD_NUMBER>"},
		{"Claim number: 2024-001234", "Claim number: <HEALTH_RECORD_NUMBER>"},
		{"Prior authorization number: PA123456789", "Prior authorization number: <HEALTH_RECORD_NUMBER>"},
		{"OHIP 1234-567-890", "OHIP <HEALTH_RECORD_NUMBER>"},
		{"Patientennummer 4711-0815", "Patientennummer <HEALTH_RECORD_NUMBER>"},
		{"LANR 123456601", "LANR <DE_PHYSICIAN_NUMBER>"},
		{"Betriebsstättennummer: 721234500", "Betriebsstättennummer: <DE_PRACTICE_NUMBER>"},
		{"Member since 2019", "Member since 2019"},
		{"claim amount 123456", "claim amount 123456"},
		{"policy number expiry 20310501", "policy number expiry 20310501"},
		{"Radeon RX 580 graphics card", "Radeon RX 580 graphics card"},
		{"patient id: 2024-01-15", "patient id: 2024-01-15"},
	})
}

// The numbers with a check character of their own match near a word that names them, and an Indian
// permanent account number in capitals matches alone.
func TestCheckedIdentifiersMatchNearTheirName(t *testing.T) {
	t.Parallel()
	requirePresetRedacts(t, PatternNationalIdentifiers, []struct{ input, want string }{
		{"ACUPA7085R", "<IN_PERMANENT_ACCOUNT_NUMBER>"},
		{"PAN: acupa7085r", "PAN: <IN_PERMANENT_ACCOUNT_NUMBER>"},
		{"ACUDA7085R", "ACUDA7085R"},
		{"ACUPA0000R", "ACUPA0000R"},
		{"acupa7085r", "acupa7085r"},
		{"ACUPA7085RR", "ACUPA7085RR"},
		{"Voter ID: WKH1186253", "Voter ID: <IN_VOTER_ID>"},
		{"EPIC no. wkh1186253", "EPIC no. <IN_VOTER_ID>"},
		{"WKH1186253", "WKH1186253"},
		{"Voter ID: WKH0000000", "Voter ID: WKH0000000"},
		{"UEN 53143018M", "UEN <SG_UNIQUE_ENTITY_NUMBER>"},
		{"UEN: 201801863N", "UEN: <SG_UNIQUE_ENTITY_NUMBER>"},
		{"UEN T08LL0003B", "UEN <SG_UNIQUE_ENTITY_NUMBER>"},
		{"UEN s16fc0121d", "UEN <SG_UNIQUE_ENTITY_NUMBER>"},
		{"UEN 00192200C", "UEN 00192200C"},
		{"UEN T02WW6789H", "UEN T02WW6789H"},
		{"T08LL0003B", "T08LL0003B"},
		{"UTR 1955839661", "UTR <UK_TAXPAYER_REFERENCE>"},
		{"Unique Taxpayer Reference: 19558 39661", "Unique Taxpayer Reference: <UK_TAXPAYER_REFERENCE>"},
		{"UTR 2955839661", "UTR 2955839661"},
		{"1955839661", "1955839661"},
	})
	requirePresetRedacts(t, PatternHealthIdentifiers, []struct{ input, want string }{
		{"DEA# AB1234563", "DEA# <US_DEA_NUMBER>"},
		{"DEA number: f91234563", "DEA number: <US_DEA_NUMBER>"},
		{"DEA AB1234564", "DEA AB1234564"},
		{"DEA IB1234563", "DEA IB1234563"},
		{"AB1234563", "AB1234563"},
	})
}

// Every unique entity number that python-stdnum lists as found online, of each of the three kinds.
func TestSingaporeUENsFoundOnline(t *testing.T) {
	t.Parallel()
	for _, number := range []string{"00416700K", "10839500J", "53143018M", "53329865B", "198101793G", "201933247R", "S16FC0121D",
		"S65SS0033F", "T01FC6132D", "T11LL2079G"} {
		if !singaporeUENValid([]byte(number)) {
			t.Errorf("%s is invalid", number)
		}
	}
	for _, number := range []string{"00192200C", "1234567890", "T02LL67890", "R2345678H", "W23LL6789H"} {
		if singaporeUENValid([]byte(number)) {
			t.Errorf("%s is valid", number)
		}
	}
}
