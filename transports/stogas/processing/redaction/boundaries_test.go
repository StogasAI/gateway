package redaction

import (
	"strings"
	"testing"
)

// besideText holds one value of each preset that a text can hold beside other text without a space.
var besideText = []struct {
	preset             Pattern
	value, placeholder string
}{
	{PatternEmailAddress, "ana.silva+news@contoso.com", "<EMAIL_ADDRESS>"},
	{PatternPhoneNumber, "+447700900123", "<PHONE_NUMBER>"},
	{PatternPhoneNumber, "+44 7700 900123", "<PHONE_NUMBER>"},
	{PatternPhoneNumber, "(415) 555-2671", "<PHONE_NUMBER>"},
	{PatternSocialSecurityNumber, "856-45-6789", "<US_SSN>"},
	{PatternCreditCardNumber, "4532015112830366", "<PAYMENT_CARD>"},
	{PatternCreditCardNumber, "4532 0151 1283 0366", "<PAYMENT_CARD>"},
	{PatternIPAddress, "198.51.100.24", "<IP_ADDRESS>"},
	{PatternIPAddress, "2001:db8:85a3::8a2e:370:7334", "<IP_ADDRESS>"},
	{PatternBankIdentifiers, "GB82WEST12345698765432", "<IBAN>"},
	{PatternBankIdentifiers, "GB82 WEST 1234 5698 7654 32", "<IBAN>"},
	{PatternNationalIdentifiers, "110101199003071233", "<CN_RESIDENT_ID>"},
	{PatternNationalIdentifiers, "RSSMRA85T10A562S", "<IT_FISCAL_CODE>"},
	{PatternAPIKeysAndSecrets, "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a", "<VENDOR_TOKEN>"},
}

// Chinese, Japanese, Thai and Korean put no space between a value and the word beside it, and punctuation,
// source code, tables and the names of files touch values in every language. Only the value is replaced.
func TestValuesBesideOtherText(t *testing.T) {
	t.Parallel()
	for _, test := range besideText {
		policy := mustCompilePolicy(t, Options{Patterns: []Pattern{test.preset}})
		for _, beside := range [][2]string{
			{"请联系", "谢谢"}, {"メールは", "です"}, {"サーバー", "ー"}, {"ติดต่อ", "ครับ"}, {"ຕິດຕໍ່", "ໄດ້"}, {"ទាក់ទង", "ណា"}, {"ဆက်သွယ်ရန်", "ပါ"}, {"연락처", "으로"},
			{"почта", "или"}, {"संपर्क", "पर"}, {"اتصل", "الآن"}, {"：", "。"}, {"「", "」"}, {"（", "）"}, {" ", " "}, {"​", "​"}, {"“", "”"}, {"—", "…"},
			{"(", ")"}, {"'", "'"}, {"`", "`"}, {"**", "**"}, {"|", "|"}, {"x|", "|y"}, {"<td>", "</td>"}, {"user=", ";"}, {"a=1&b=", "&c=2"}, {"{", "}"}, {"#", "#"}, {"/", "/"},
		} {
			source, want := beside[0]+test.value+beside[1], beside[0]+test.placeholder+beside[1]
			if out, _, err := NewWithPolicy(policy).redactBytes([]byte(source)); err != nil || string(out) != want {
				t.Errorf("%s: %q => %q, %v; want %q", test.preset, source, out, err, want)
			}
		}
		if test.preset == PatternAPIKeysAndSecrets {
			// An underscore can belong to a token.
			continue
		}
		for _, beside := range [][2]string{{"_", "_"}, {"call_", "_2024.wav"}} {
			source, want := beside[0]+test.value+beside[1], beside[0]+test.placeholder+beside[1]
			if test.preset == PatternEmailAddress {
				want = strings.Replace(want, "call_", "", 1)
			}
			if out, _, err := NewWithPolicy(policy).redactBytes([]byte(source)); err != nil || string(out) != want {
				t.Errorf("%s: %q => %q, %v; want %q", test.preset, source, out, err, want)
			}
		}
		// A letter or a digit makes the value a part of something longer. An address and a number with a
		// plus sign stay apart from the letters after them.
		for _, beside := range []string{"1", "9"} {
			source := test.value + beside
			out, changed, err := NewWithPolicy(policy).redactBytes([]byte(source))
			if err != nil || changed && strings.HasSuffix(string(out), ">"+beside) && test.preset != PatternEmailAddress {
				t.Errorf("%s: %q => %q, %v", test.preset, source, out, err)
			}
		}
	}
}

// An address ends where a top-level domain does that its text does not go on, and starts after what only
// separates text.
func TestAddressesInsideOtherText(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ source, want string }{
		// Names of files, footnotes and counters.
		{"ana@contoso.com_2024.csv", "<EMAIL_ADDRESS>_2024.csv"},
		{"ana@contoso.com-2024", "<EMAIL_ADDRESS>-2024"},
		{"ana@contoso.com1 and bo@contoso.co.uk2", "<EMAIL_ADDRESS>1 and <EMAIL_ADDRESS>2"},
		{"ana@contoso.com.1", "<EMAIL_ADDRESS>.1"},
		{"ana@163.com1", "<EMAIL_ADDRESS>1"},
		// Text that lost its spaces.
		{"ana@contoso.comPhone", "<EMAIL_ADDRESS>Phone"},
		{"Mail ana@contoso.com.Thanks", "Mail <EMAIL_ADDRESS>.Thanks"},
		{"Hi!ana@contoso.com", "Hi!<EMAIL_ADDRESS>"},
		{"ana@contoso.com请访问www.contoso.com", "<EMAIL_ADDRESS>请访问www.contoso.com"},
		{"ana@contoso.local请", "<EMAIL_ADDRESS>请"},
		{"...ana@contoso.com", "...<EMAIL_ADDRESS>"},
		// Several addresses, with the separators of lists, forms and paths.
		{"ana@contoso.com-bo@contoso.com", "<EMAIL_ADDRESS>-<EMAIL_ADDRESS>"},
		{"ana@contoso.com/bo@contoso.com", "<EMAIL_ADDRESS>/<EMAIL_ADDRESS>"},
		{"ana@contoso.com;bo@contoso.com,li@contoso.com", "<EMAIL_ADDRESS>;<EMAIL_ADDRESS>,<EMAIL_ADDRESS>"},
		{"to=ana%40contoso.com%2Cbo%40contoso.com", "to=<EMAIL_ADDRESS>%2C<EMAIL_ADDRESS>"},
		{"to=%20ana@contoso.com&cc=bo@contoso.com", "to=%20<EMAIL_ADDRESS>&cc=<EMAIL_ADDRESS>"},
		{"|Ana|ana@contoso.com|", "|Ana|<EMAIL_ADDRESS>|"},
		{"/home/ana@contoso.com/notes.txt", "/home/<EMAIL_ADDRESS>/notes.txt"},
		{"user=ana@contoso.com action=login", "user=<EMAIL_ADDRESS> action=login"},
		{"email = 'ana@contoso.com'", "email = '<EMAIL_ADDRESS>'"},
		// The signs of Japanese text, and the addresses of Japanese mobile networks.
		{"ana＠contoso.co.jp", "<EMAIL_ADDRESS>"},
		{"ana..silva.@docomo.ne.jp", "<EMAIL_ADDRESS>"},
		// Addresses that hold another one, or a separator.
		{"bounces+12-ana=contoso.com@mail.contoso.io", "<EMAIL_ADDRESS>"},
		{"SRS0=HHH=TT=contoso.com=ana@forward.io", "SRS0=HHH=TT=contoso.com=<EMAIL_ADDRESS>"},
		{"ana.silva_contoso.com#EXT#@fabrikam.onmicrosoft.com", "<EMAIL_ADDRESS>"},
		{"r&d@contoso.com", "<EMAIL_ADDRESS>"},
		{"o'brien@contoso.com", "<EMAIL_ADDRESS>"},
		// Domains of every form.
		{"ana@mail.contoso.co.uk, ana@contoso.museum, ana@contoso.xn--p1ai", "<EMAIL_ADDRESS>, <EMAIL_ADDRESS>, <EMAIL_ADDRESS>"},
		{"ana@mail.contoso.ck and ana@corp.contoso.internal", "<EMAIL_ADDRESS> and <EMAIL_ADDRESS>"},
		{"用户@例子.公司 и почта@пример.рф", "<EMAIL_ADDRESS> и <EMAIL_ADDRESS>"},
		{"ANA@CONTOSO.COM", "<EMAIL_ADDRESS>"},
		// No address.
		{"react@18.3.1-canary.2 and lib@1.0.0.rc1 and foo@bar.baz_qux", "react@18.3.1-canary.2 and lib@1.0.0.rc1 and foo@bar.baz_qux"},
		{"dev@example.com_2024 and dev@contoso.com.example and @contoso.com", "dev@example.com_2024 and dev@contoso.com.example and @contoso.com"},
		{"git@github.com-work:team/app.git", "git@github.com-work:team/app.git"},
		{"ana@contoso and ana@.com and ana@-contoso.com", "ana@contoso and ana@.com and ana@-contoso.com"},
	} {
		policy := mustCompilePolicy(t, Options{Patterns: emails})
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%q\n  got %q, %v\n want %q", test.source, out, err, test.want)
		}
	}
}

// A word names the numbers beside it in the language of the people who have them, in the keys of source
// code and JSON, and for a whole list or column.
// Names with an at sign that are no addresses.
func TestNamesWithAnAtSign(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}})
	for _, source := range []string{
		"<img src=\"/icons/logo@2x.png\" srcset=\"logo@3x.webp 3x\">", "systemctl status getty@tty1.service", `{"manager@odata.bind":"/users/1","members@odata.type":"#x"}`,
		"this@MainActivity.finish()", "super@Outer.close()", "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "git@github.com:contoso/app.git",
		"react@18.2.0", "curve25519-sha256@libssh.org", "npm i lodash@4.17.21 @types/node@22.x", "icon@180w.png", "@media screen", "bundle@1.0.0-build.json",
	} {
		if out, changed, err := NewWithPolicy(policy).redactBytes([]byte(source)); err != nil || changed {
			t.Errorf("%q became %q, %v", source, out, err)
		}
	}
	for source, want := range map[string]string{
		"ana@corp.local and bo@mail.contoso": "<EMAIL_ADDRESS> and <EMAIL_ADDRESS>",
		"info@odata.org, thisbe@contoso.com": "<EMAIL_ADDRESS>, <EMAIL_ADDRESS>",
		"ana@contoso.com.png":                "<EMAIL_ADDRESS>.png",
	} {
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(source)); err != nil || string(out) != want {
			t.Errorf("%q became %q, %v, want %q", source, out, err, want)
		}
	}
}

func TestLabelsNameNumbers(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		preset       Pattern
		source, want string
	}{
		{PatternNationalIdentifiers, "SIN: 123-456-782", "SIN: <CA_SOCIAL_INSURANCE_NUMBER>"},
		{PatternNationalIdentifiers, "Mon NAS est 123 456 782", "Mon NAS est <CA_SOCIAL_INSURANCE_NUMBER>"},
		{PatternNationalIdentifiers, "NI number: AB123456C", "NI number: <UK_NATIONAL_INSURANCE_NUMBER>"},
		{PatternNationalIdentifiers, "HENKILÖTUNNUS 131052-308T", "HENKILÖTUNNUS <FI_PERSONAL_ID>"},
		{PatternNationalIdentifiers, "주민번호 9001011234567", "주민번호 <KR_RESIDENT_NUMBER>"},
		{PatternNationalIdentifiers, "P.IVA 12345678903", "P.IVA <IT_VAT_NUMBER>"},
		{PatternNationalIdentifiers, "身份证号110101199003071233，谢谢", "身份证号<CN_RESIDENT_ID>，谢谢"},
		{PatternNationalIdentifiers, "SV-Nummer: 15 070649 C 103", "SV-Nummer: <DE_SOCIAL_SECURITY_NUMBER>"},
		{PatternSocialSecurityNumber, `{"ssnValue":"856456789","customerSsn":856456789}`, `{"ssnValue":"<US_SSN>","customerSsn":<US_SSN>}`},
		{PatternSocialSecurityNumber, "name,ssn\n" + strings.Repeat("Ana Silva of Contoso,856456789\n", 40), "name,ssn\n" + strings.Repeat("Ana Silva of Contoso,<US_SSN>\n", 40)},
		{PatternSocialSecurityNumber, "The assn 856456789 and the lesson 856456789 are counters", "The assn 856456789 and the lesson 856456789 are counters"},
		{PatternCreditCardNumber, `{"creditCardNumber":"4532015112830"}`, `{"creditCardNumber":"<PAYMENT_CARD>"}`},
		{PatternCreditCardNumber, "Карта 4532015112830", "Карта <PAYMENT_CARD>"},
		{PatternCreditCardNumber, "Ana,378282246317398\nBo,6011000990173910", "Ana,<PAYMENT_CARD>\nBo,<PAYMENT_CARD>"},
	} {
		policy := mustCompilePolicy(t, Options{Patterns: []Pattern{test.preset}})
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%s: %q\n  got %q, %v\n want %q", test.preset, test.source, out, err, test.want)
		}
	}
}

// A phone number without its country code is one only right after a word such as "Tel.", because every
// country groups its own numbers in its own way.
func TestLabeledPhoneNumbers(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ source, want string }{
		{"Tel: 020 7946 0123.", "Tel: <PHONE_NUMBER>."},
		{"Mobile (work): 07700 900123", "Mobile (work): <PHONE_NUMBER>"},
		{"Tél. 06 12 34 56 78 ou 06.98.76.54.32", "Tél. <PHONE_NUMBER> ou <PHONE_NUMBER>"},
		{"Handy: 0151/23456789", "Handy: <PHONE_NUMBER>"},
		{"Telefono: (06) 6982 1234", "Telefono: <PHONE_NUMBER>"},
		{"Celular: (11) 91234-5678", "Celular: <PHONE_NUMBER>"},
		{"我的手机号是13800138000，谢谢", "我的手机号是<PHONE_NUMBER>，谢谢"},
		{"電話番号：０９０-１２３４-５６７８", "電話番号：<PHONE_NUMBER>"},
		{"휴대폰 010-1234-5678로 연락", "휴대폰 <PHONE_NUMBER>로 연락"},
		{"ТЕЛ. 8 (495) 123-45-67", "ТЕЛ. <PHONE_NUMBER>"},
		{"Phone: 0044 20 7946 0123", "Phone: <PHONE_NUMBER>"},
		{`{"phoneNumber":"07700900123","phone_number":"020 7946 0123","id":12345678}`, `{"phoneNumber":"<PHONE_NUMBER>","phone_number":"<PHONE_NUMBER>","id":12345678}`},
		{`<a href="tel:02079460123">Call</a>`, `<a href="tel:<PHONE_NUMBER>">Call</a>`},
		{"Tel. 020 7946 0123 / 07700 900123 ext. 12", "Tel. <PHONE_NUMBER> / <PHONE_NUMBER>"},
		{"Phone: +44 20 7946 0123, order 12345678", "Phone: <PHONE_NUMBER>, order 12345678"},
		{"Phone: +44 20 7946 0123, 07700 900123, (415) 555-2671, 020 7946 0124", "Phone: <PHONE_NUMBER>, <PHONE_NUMBER>, <PHONE_NUMBER>, <PHONE_NUMBER>"},
		{"Call +44 20 7946 0123, 12345678 or (415) 555-2671, 12345678", "Call <PHONE_NUMBER>, 12345678 or <PHONE_NUMBER>, 12345678"},
		{"{\"phones\":[\"07700900123\",\"07700900124\",\"07700900125\"]}\n{\"phones\":[\"07700900126\",\"07700900127\",\"07700900128\"]}", "{\"phones\":[\"<PHONE_NUMBER>\",\"<PHONE_NUMBER>\",\"<PHONE_NUMBER>\"]}\n{\"phones\":[\"<PHONE_NUMBER>\",\"<PHONE_NUMBER>\",\"<PHONE_NUMBER>\"]}"},
		{"Phones: 020 7946 0123, 07700 900123 and (01632) 960123", "Phones: <PHONE_NUMBER>, <PHONE_NUMBER> and <PHONE_NUMBER>"},
		{"My phone number is 07700 900123, call my phone at 020 7946 0123", "My phone number is <PHONE_NUMBER>, call my phone at <PHONE_NUMBER>"},
		{"https://wa.me/447700900123 and whatsapp://send?phone=447700900123", "https://wa.me/<PHONE_NUMBER> and whatsapp://send?phone=<PHONE_NUMBER>"},
		// Countries with short numbers.
		{"Sími/Tel: 555 1234, Tel. +376 123 456, Tlf.: 22 33 44 55, Tel 91234567", "Sími/Tel: <PHONE_NUMBER>, Tel. <PHONE_NUMBER>, Tlf.: <PHONE_NUMBER>, Tel <PHONE_NUMBER>"},
		// The shapes in which JSON holds contacts.
		{`{"phones":["07700900123","07700900124"]}`, `{"phones":["<PHONE_NUMBER>","<PHONE_NUMBER>"]}`},
		{`{"phoneNumbers":[{"value":"07700 900123","type":"work"}]}`, `{"phoneNumbers":[{"value":"<PHONE_NUMBER>","type":"work"}]}`},
		{`{"contacts":[{"type":"mobile","number":"07700900123"},{"type": "fax", "value": "07700900124"}]}`, `{"contacts":[{"type":"mobile","number":"<PHONE_NUMBER>"},{"type": "fax", "value": "<PHONE_NUMBER>"}]}`},
		{"{\n  \"phones\": [\n    {\n      \"number\": \"07700900123\"\n    }\n  ]\n}", "{\n  \"phones\": [\n    {\n      \"number\": \"<PHONE_NUMBER>\"\n    }\n  ]\n}"},
		{`{"mobilePhone":447700900123}`, `{"mobilePhone":<PHONE_NUMBER>}`},
		// What a label is part of, or what follows it, can name another number.
		{`{"phone_id":"12345678","phoneVerifiedAt":"1734220800","phone":{"id":"12345678"},"mobile_users":"12345678"}`, `{"phone_id":"12345678","phoneVerifiedAt":"1734220800","phone":{"id":"12345678"},"mobile_users":"12345678"}`},
		{`{"desktop":23456789,"mobile":12345678}`, `{"desktop":23456789,"mobile":12345678}`},
		{`{"mobile":{"os":"iOS","build":"12345678"}}`, `{"mobile":{"os":"iOS","build":"12345678"}}`},
		{"iPhone 12345678, telephones 12 345 678 and 212-555-0123", "iPhone 12345678, telephones <PHONE_NUMBER> and 212-555-0123"},
		// The word names only what comes right after it.
		{"020 7946 0123 is the number", "020 7946 0123 is the number"},
		{"Phone calls last year, order 12345678", "Phone calls last year, order 12345678"},
		{"Phone updated 2026-12-15 14:30", "Phone updated 2026-12-15 14:30"},
		{"Phone updated 15.12.2026, 12/15/2026, 20261215", "Phone updated 15.12.2026, 12/15/2026, 20261215"},
		{"VoIP phone 198.51.100.24", "VoIP phone 198.51.100.24"},
		{"Mobile Safari drops text.\n\n## 0.18.14 (2021-05-28)", "Mobile Safari drops text.\n\n## 0.18.14 (2021-05-28)"},
		{"Phone fixes in 0.18.14 (2021-05-28)", "Phone fixes in 0.18.14 (2021-05-28)"},
		{"Phone number:\n\n020 7946 0123", "Phone number:\n\n<PHONE_NUMBER>"},
		{"Phone no. 020 7946 0123, +44  (0)20 7946 0123", "Phone no. <PHONE_NUMBER>, <PHONE_NUMBER>"},
		{"phone // [52..61]   +4        3  0123456789", "phone // [52..61]   +4        3  0123456789"},
		{"Phone 1234567, phone 12 34 56 and phone 12345678901234", "Phone 1234567, phone 12 34 56 and phone 12345678901234"},
		{"Hotel 12345678 and intelligence 12345678", "Hotel 12345678 and intelligence 12345678"},
	} {
		policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternPhoneNumber}})
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%q\n  got %q, %v\n want %q", test.source, out, err, test.want)
		}
	}
}

// In a table, only the heading of a column says what its numbers are.
func TestHeadingsNameTheirColumns(t *testing.T) {
	t.Parallel()
	wide := strings.Repeat("Lorem ipsum dolor sit amet, ", 8)
	for _, test := range []struct{ name, source, want string }{
		{"CSV", "name,phone,customer_id\nAna,07700900123,10023456\nBo,91234567,10023457", "name,phone,customer_id\nAna,<PHONE_NUMBER>,10023456\nBo,<PHONE_NUMBER>,10023457"},
		{"two in a cell", "name,phone,order\nAna,07700900123 / 07700900124,10023456\nBo,(415) 555-2671,10023457", "name,phone,order\nAna,<PHONE_NUMBER> / <PHONE_NUMBER>,10023456\nBo,<PHONE_NUMBER>,10023457"},
		{"CSV with quotes", "\"Name\",\"Phone Number\"\r\n\"Silva, Ana\",\"07700 900123\"\r\n\"Berg, Bo\",\"07700 900124\"\r\n", "\"Name\",\"Phone Number\"\r\n\"Silva, Ana\",\"<PHONE_NUMBER>\"\r\n\"Berg, Bo\",\"<PHONE_NUMBER>\"\r\n"},
		{"semicolons", "Name;Umsatz;Telefon\nAna;1.234,56;030 12345678\nBo;7,5;030 12345679", "Name;Umsatz;Telefon\nAna;1.234,56;<PHONE_NUMBER>\nBo;7,5;<PHONE_NUMBER>"},
		{"tabs", "氏名\t電話番号\n山田\t0312345678\n", "氏名\t電話番号\n山田\t<PHONE_NUMBER>\n"},
		{"Markdown", "| Name | **Mobile** |\n|:-----|-------:|\n| Ana  | 07700 900123 |\n| Bo   | 07700 900124 |", "| Name | **Mobile** |\n|:-----|-------:|\n| Ana  | <PHONE_NUMBER> |\n| Bo   | <PHONE_NUMBER> |"},
		{"psql", " name | phone\n------+-------------\n Ana  | 07700900123\n Bo   | 07700900124\n(2 rows)", " name | phone\n------+-------------\n Ana  | <PHONE_NUMBER>\n Bo   | <PHONE_NUMBER>\n(2 rows)"},
		{"after an introduction", "Here are our customers, please check them:\nname,phone\nAna,07700900123", "Here are our customers, please check them:\nname,phone\nAna,<PHONE_NUMBER>"},
		{"wide rows", "ssn,notes\n" + strings.Repeat("856456789,\""+wide+"\"\n", 3), "ssn,notes\n" + strings.Repeat("<US_SSN>,\""+wide+"\"\n", 3)},
		// Another column, another table, and a heading that names something else.
		{"another column", "phone,order\nnone,10023456", "phone,order\nnone,10023456"},
		{"after the table", "name,phone\nAna,07700900123\n\norder,count\nx,10023456", "name,phone\nAna,<PHONE_NUMBER>\n\norder,count\nx,10023456"},
		{"another width", "name,phone\na,b,c\nx,10023456", "name,phone\na,b,c\nx,10023456"},
		{"another heading", "app,phone_id,mobile users\nx,10023456,10023457", "app,phone_id,mobile users\nx,10023456,10023457"},
		{"inside a cell", "name,phone\nAna,order 10023456", "name,phone\nAna,order 10023456"},
		{"a long cell", "a," + strings.Repeat("my phone broke and ", 5) + "\nb,10023456", "a," + strings.Repeat("my phone broke and ", 5) + "\nb,10023456"},
	} {
		policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternPhoneNumber, PatternSocialSecurityNumber}})
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%s: %q\n  got %q, %v\n want %q", test.name, test.source, out, err, test.want)
		}
	}
}

// A term is a word of its own where the text shows where words end. Chinese, Japanese, Thai, Lao, Khmer and
// Burmese text does not, and a Korean particle follows a name without a space.
func TestTermsInTextWithoutSpaces(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ term, source, want string }{
		{"张伟", "请联系张伟先生", "请联系<CUSTOM_PII>先生"},
		{"山田太郎", "担当は山田太郎です", "担当は<CUSTOM_PII>です"},
		{"サーバー", "新サーバーー", "新<CUSTOM_PII>ー"},
		{"สมชาย", "ติดต่อสมชายครับ", "ติดต่อ<CUSTOM_PII>ครับ"},
		{"김철수", "어제 김철수에게 말했다", "어제 <CUSTOM_PII>에게 말했다"},
		{"Halvorsen", "请联系Halvorsen先生", "请联系<CUSTOM_PII>先生"},
		{"Halvorsen", "Halvorsens und éHalvorsen", "Halvorsens und éHalvorsen"},
		{"Иванов", "Иванова и Иванов", "Иванова и <CUSTOM_PII>"},
	} {
		policy := mustCompilePolicy(t, Options{Literals: []Literal{{Text: test.term}}})
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%q in %q => %q, %v; want %q", test.term, test.source, out, err, test.want)
		}
	}
}
