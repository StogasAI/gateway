package inputfiles

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
)

// linked builds a Word file whose document names each further part by its kind, such as numbering.
func linked(t testing.TB, body string, parts ...string) []byte {
	relationships, files := `<Relationships>`, []string(nil)
	for i := 0; i < len(parts); i += 2 {
		relationships += fmt.Sprintf(`<Relationship Id="rId%d" Type="x/%s" Target="part%d.xml"/>`, i/2+1, parts[i], i/2+1)
		files = append(files, fmt.Sprintf("word/part%d.xml", i/2+1), parts[i+1])
	}
	return word(t, body, append(files, "word/_rels/document.xml.rels", relationships+`</Relationships>`)...)
}

// extracted returns the text of a file that must be readable.
func extracted(t *testing.T, data []byte, kind officeKind) string {
	t.Helper()
	text, err := extractOffice(data, kind, nil)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestWordListsShowTheirNumbers(t *testing.T) {
	level := func(n int, format, text string, more ...string) string {
		return fmt.Sprintf(`<w:lvl w:ilvl="%d"><w:start w:val="1"/><w:numFmt w:val="%s"/>%s<w:lvlText w:val="%s"/></w:lvl>`, n, format, strings.Join(more, ""), text)
	}
	definition := func(id int, levels ...string) string {
		return fmt.Sprintf(`<w:abstractNum w:abstractNumId="%d">%s</w:abstractNum>`, id, strings.Join(levels, ""))
	}
	list := func(id, definition int, changes ...string) string {
		return fmt.Sprintf(`<w:num w:numId="%d"><w:abstractNumId w:val="%d"/>%s</w:num>`, id, definition, strings.Join(changes, ""))
	}
	paragraph := func(properties, text string) string {
		return `<w:p><w:pPr>` + properties + `</w:pPr><w:r><w:t>` + text + `</w:t></w:r></w:p>`
	}
	in := func(list, level int) string {
		return fmt.Sprintf(`<w:numPr><w:ilvl w:val="%d"/><w:numId w:val="%d"/></w:numPr>`, level, list)
	}
	// items holds a list, a level and a text for each item.
	items := func(items ...any) string {
		body := ""
		for i := 0; i < len(items); i += 3 {
			body += paragraph(in(items[i].(int), items[i+1].(int)), items[i+2].(string))
		}
		return body
	}
	contract := definition(0, level(0, "decimal", "%1."), level(1, "lowerLetter", "%2)"), level(2, "lowerRoman", "%1.%2.%3"))
	for _, tc := range []struct{ name, numbering, styles, body, want string }{
		{"lists of one definition share their count, and a list can start it again", contract + list(1, 0) + list(2, 0) +
			list(3, 0, `<w:lvlOverride w:ilvl="0"><w:startOverride w:val="5"/></w:lvlOverride>`), "",
			items(1, 0, "one", 1, 1, "its a", 1, 1, "its b", 1, 0, "two", 1, 1, "a again", 2, 0, "three", 3, 0, "five", 3, 0, "six", 1, 0, "seven"),
			"1. one\n  a) its a\n  b) its b\n2. two\n  a) a again\n3. three\n5. five\n6. six\n7. seven"},
		{"a new start above the item counts too", contract + list(1, 0) + list(2, 0, `<w:lvlOverride w:ilvl="0"><w:startOverride w:val="4"/></w:lvlOverride>`), "",
			items(1, 0, "one", 2, 2, "below"), "1. one\n    4.a.i below"},
		{"levels without an item show their first number", contract + list(1, 0), "", items(1, 2, "deep", 1, 0, "one"), "    1.a.i deep\n2. one"},
		{"a level that says when it starts again", definition(0, level(0, "decimal", "%1."), level(1, "decimal", "%2.", `<w:lvlRestart w:val="0"/>`), level(2, "decimal", "%3.", `<w:lvlRestart w:val="1"/>`)) + list(1, 0), "",
			items(1, 0, "a", 1, 1, "b", 1, 2, "c", 1, 1, "goes on", 1, 2, "goes on too", 1, 0, "d", 1, 1, "never again", 1, 2, "again"),
			"1. a\n  1. b\n    1. c\n  2. goes on\n    2. goes on too\n2. d\n  3. never again\n    1. again"},
		{"a contract counts every level in digits", definition(0, level(0, "upperRoman", "Article %1."), level(1, "decimalZero", "%1.%2", `<w:isLgl/>`)) + list(1, 0), "",
			items(1, 0, "a", 1, 0, "b", 1, 1, "c"), "Article I. a\nArticle II. b\n  2.1 c"},
		{"a level without a number leaves no dot", definition(0, level(0, "none", ""), level(1, "decimal", "%1.%2"), level(2, "none", "Note:")) + list(1, 0), "",
			items(1, 0, "plain", 1, 1, "numbered", 1, 2, "with a word"), "plain\n\n  1 numbered\n    Note: with a word"},
		{"a bullet shows as a dash, and a check mark stays", definition(0, level(0, "bullet", "\uf0b7", `<w:rPr><w:rFonts w:ascii="Symbol"/></w:rPr>`), level(1, "bullet", "\uf0fc", `<w:rPr><w:rFonts w:ascii="Wingdings"/></w:rPr>`)) + list(1, 0), "",
			items(1, 0, "point", 1, 1, "done"), "- point\n  - ✓ done"},
		{"a list style holds the levels of another definition", definition(0, level(0, "upperLetter", "%1:"), `<w:styleLink w:val="Letters"/>`) + definition(1, `<w:numStyleLink w:val="Letters"/>`) + list(1, 1), "",
			items(1, 0, "a", 1, 0, "b"), "A: a\nB: b"},
		{"a list can change a level", contract + list(1, 0, `<w:lvlOverride w:ilvl="0"><w:startOverride w:val="3"/>`+
			`<w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/><w:lvlText w:val="(%1)"/></w:lvl></w:lvlOverride>`), "", items(1, 0, "a", 1, 1, "b"), "(3) a\n  a) b"},
		{"an unknown list has dashes, and list 0 is none", contract + list(1, 0), "", items(9, 0, "unknown", 0, 0, "none", 1, 0, "known"), "- unknown\n\nnone\n\n1. known"},
		{"a paragraph that holds a section's end or whose own end was deleted has no number", contract + list(1, 0), "",
			items(1, 0, "a") + `<w:p><w:pPr>` + in(1, 0) + `<w:sectPr/></w:pPr></w:p>` + paragraph(in(1, 0)+`<w:rPr><w:del w:id="1"/></w:rPr>`, "deleted end") +
				// An empty item counts, also one with an empty run before a section's end.
				`<w:p><w:pPr>` + in(1, 0) + `</w:pPr></w:p><w:p><w:pPr>` + in(1, 0) + `<w:sectPr/></w:pPr><w:r/></w:p>` + items(1, 0, "b"),
			"1. a\n\ndeleted end\n\n4. b"},
		{"styles give lists, levels and headings to those that they are the base of", contract + definition(1, level(0, "decimal", "%1"), level(1, "decimal", "%1.%2")) + list(1, 0) + list(2, 1),
			`<w:style w:type="paragraph" w:styleId="H1"><w:name w:val="heading 1"/><w:pPr><w:numPr><w:numId w:val="2"/></w:numPr></w:pPr></w:style>` +
				`<w:style w:type="paragraph" w:styleId="H2"><w:name w:val="heading 2"/><w:basedOn w:val="H1"/><w:pPr><w:numPr><w:ilvl w:val="1"/></w:numPr></w:pPr></w:style>` +
				`<w:style w:type="paragraph" w:styleId="H2Blue"><w:name w:val="Blue"/><w:basedOn w:val="H2"/></w:style>` +
				`<w:style w:type="paragraph" w:styleId="Appendix"><w:name w:val="Appendix"/><w:basedOn w:val="H2"/><w:pPr><w:numPr><w:numId w:val="0"/></w:numPr></w:pPr></w:style>`,
			paragraph(`<w:pStyle w:val="H1"/>`, "Scope") + paragraph(`<w:pStyle w:val="H2"/>`, "Terms") + paragraph(`<w:pStyle w:val="H2Blue"/>`, "Parties") +
				paragraph(`<w:pStyle w:val="Appendix"/>`, "Forms") + paragraph(`<w:pStyle w:val="H1"/>`+in(0, 0), "Preface") + paragraph(`<w:pStyle w:val="H1"/>`, "Price"),
			"# 1 Scope\n\n## 1.1 Terms\n\n## 1.2 Parties\n\n## Forms\n\n# Preface\n\n# 2 Price"},
		{"the default style is that of a paragraph that names none or one that the file lacks", contract + list(1, 0),
			`<w:style w:type="paragraph" w:default="1" w:styleId="Base"><w:name w:val="Normal"/><w:pPr><w:numPr><w:numId w:val="1"/></w:numPr></w:pPr></w:style>` +
				`<w:style w:type="character" w:default="1" w:styleId="Font"><w:name w:val="Default Paragraph Font"/></w:style><w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/></w:style>`,
			paragraph("", "a") + paragraph(`<w:pStyle w:val="Missing"/>`, "b") + paragraph(`<w:pStyle w:val="Quote"/>`, "quoted"), "1. a\n2. b\n\nquoted"},
		{"a label past any that a person writes is left out", definition(0, level(0, "decimal", strings.Repeat("x", 1<<10)+"%1")) + list(1, 0), "", items(1, 0, "a"), "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := extracted(t, linked(t, tc.body, "numbering", `<w:numbering>`+tc.numbering+`</w:numbering>`, "styles", `<w:styles>`+tc.styles+`</w:styles>`), officeDocument)
			if got != tc.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestListNumbersFollowTheirFormat(t *testing.T) {
	for _, tc := range []struct {
		format string
		number int
		want   string
	}{
		{"decimal", 12, "12"}, {"", 3, "3"}, {"none", 3, ""}, {"bullet", 3, ""},
		{"decimalZero", 7, "07"}, {"decimalZero", 107, "107"}, {"001, 002, 003, ...", 7, "007"}, {"00001, 00002, 00003, ...", 7, "00007"}, {"000000001, 000000002, ...", 7, "00007"},
		{"lowerLetter", 1, "a"}, {"upperLetter", 26, "Z"}, {"lowerLetter", 28, "bb"}, {"lowerLetter", 0, "0"}, {"lowerLetter", 1 << 20, "1048576"},
		// OpenDocument goes on with two letters as a sheet names its columns.
		{"a", 28, "ab"}, {"A", 53, "BA"},
		{"lowerRoman", 1994, "mcmxciv"}, {"upperRoman", 4, "IV"}, {"upperRoman", 4000, "4000"}, {"lowerRoman", -1, "-1"},
		{"russianLower", 3, "в"}, {"russianLower", 30, "30"}, {"а, б, .., аа, аб, ... (ru)", 2, "б"}, {"А, Б, .., Аа, Аб, ... (bg)", 2, "2"},
		{"hebrew1", 10, "י"}, {"hebrew1", 11, "11"}, {"arabicAbjad", 3, "ج"}, {"أ, ب, ت, ...", 3, "ت"}, {"thaiLetters", 2, "ข"}, {"ganada", 2, "나"},
		{"aiueo", 1, "ア"}, {"iroha", 2, "ロ"}, {"ideographTraditional", 1, "甲"}, {"ideographZodiac", 12, "亥"},
		{"decimalEnclosedCircleChinese", 20, "⑳"}, {"decimalEnclosedCircle", 21, "21"},
		{"chineseCountingThousand", 10, "十"}, {"japaneseCounting", 21, "二十一"}, {"taiwaneseCounting", 100, "100"}, {"一, 二, 三, ...", 12, "十二"},
		{"ideographLegalTraditional", 12, "壹拾貳"}, {"chineseLegalSimplified", 20, "贰拾"}, {"ideographDigital", 10, "一〇"},
		// Formats that few lists use count in digits.
		{"ordinal", 1, "1"}, {"chicago", 2, "2"}, {"Α, Β, Γ, ...", 1, "1"}, {", .", 1, "1"},
	} {
		if got := listNumber(listFormat(tc.format), tc.number); got != tc.want {
			t.Errorf("%s %d is %q, want %q", tc.format, tc.number, got, tc.want)
		}
	}
	// A file can start a list at any number.
	formats := append(slices.Collect(maps.Keys(listAlphabets)), "decimal", "decimalZero", "ideographDigital", "lowerLetter", "A", "upperRoman", "0")
	for _, format := range formats {
		for _, number := range []int{math.MinInt, -12, 0, 10, 99, 100, 26 * 26, 26*26 + 1, 4000, math.MaxInt} {
			if listNumber(listFormat(format), number) == "" {
				t.Errorf("%s %d is empty", format, number)
			}
		}
	}
}

// openDocumentFile builds a text document with the automatic styles, the body and the common styles.
func openDocumentFile(t testing.TB, automatic, body, common string, parts ...string) []byte {
	return archive(t, append([]string{
		"content.xml", `<office:document-content><office:automatic-styles>` + automatic + `</office:automatic-styles><office:body><office:text>` + body + `</office:text></office:body></office:document-content>`,
		"styles.xml", `<office:document-styles><office:styles>` + common + `</office:styles></office:document-styles>`,
	}, parts...)...)
}

func TestOpenDocumentListsShowTheirNumbers(t *testing.T) {
	const number = `<text:list-level-style-number `
	style := func(name string, levels ...string) string {
		return `<text:list-style style:name="` + name + `">` + strings.Join(levels, "") + `</text:list-style>`
	}
	item := func(attributes string, content ...string) string {
		return `<text:list-item` + attributes + `>` + strings.Join(content, "") + `</text:list-item>`
	}
	list := func(attributes string, content ...string) string {
		return `<text:list` + attributes + `>` + strings.Join(content, "") + `</text:list>`
	}
	heading := func(level int, attributes, text string) string {
		return fmt.Sprintf(`<text:h text:outline-level="%d"%s>%s</text:h>`, level, attributes, text)
	}
	const p1, one = `<text:p>`, ` text:style-name="One"`
	p := func(text string) string { return p1 + text + `</text:p>` }
	levels := style("One",
		number+`text:level="1" style:num-format="1" style:num-suffix="."/>`,
		number+`text:level="2" style:num-format="a" text:display-levels="2" style:num-prefix="(" style:num-suffix=")"/>`,
		`<text:list-level-style-bullet text:level="3" text:bullet-char="•"/>`)
	outline := `<text:outline-style style:name="Outline"><text:outline-level-style text:level="1" style:num-format="1"/>` +
		`<text:outline-level-style text:level="2" style:num-format="1" text:display-levels="2"/><text:outline-level-style text:level="3" style:num-format=""/></text:outline-style>`
	for _, tc := range []struct{ name, automatic, body, common, want string }{
		{"a list inside another has its style, and only the first paragraph of an item a number", levels,
			list(one, item("", p("one"), p("still one"), list("", item("", p("a"), list("", item("", p("point")))), item("", p("b")))), item("", p("two"), list("", item("", p("a again"))))), "",
			"1. one\n\nstill one\n\n  (1.a) a\n    - point\n  (1.b) b\n2. two\n  (2.a) a again"},
		{"a list starts again unless it continues the last one or a named one", levels + style("Two", number+`text:level="1" style:num-format="I" style:num-suffix="."/>`),
			list(one+` xml:id="first"`, item("", p("one")), item("", p("two"))) + p("Between.") + list(one, item("", p("one again"))) + list(one+` text:continue-numbering="true"`, item("", p("two again"))) +
				list(` text:style-name="Two" text:continue-numbering="true"`, item("", p("another style"))) + list(one+` text:continue-list="first"`, item("", p("three"))) + list(one+` text:continue-list="missing"`, item("", p("one"))), "",
			"1. one\n2. two\n\nBetween.\n\n1. one again\n2. two again\nI. another style\n3. three\n1. one"},
		{"an item can say its number, and a header has none", levels,
			list(one, `<text:list-header>`+p("header")+`</text:list-header>`, item(` text:start-value="7"`, p("seven"), list("", item(` text:start-value="3"`, p("c")))), item("", p("eight"), list("", item("", p("a")))), item(` text:start-value="0"`, p("zero"))), "",
			"header\n\n7. seven\n  (7.c) c\n8. eight\n  (8.a) a\n0. zero"},
		{"a label as newer files write it, and letters that repeat",
			style("One", number+`text:level="1" style:num-format="A" style:num-letter-sync="true" text:start-value="28" loext:num-list-format="§%1%:"/>`, number+`text:level="2" style:num-format="i" loext:num-list-format="%1%-%2%"/>`),
			list(one, item("", p("a"), list("", item("", p("b"))))), "", "§BB: a\n  BB-i b"},
		{"an unknown style has dashes, and a level without a number nothing", style("Plain", number+`text:level="1" style:num-format=""/>`, number+`text:level="2" style:num-format=""/>`),
			list(` text:style-name="Missing"`, item("", p("dash"))) + list("", item("", p("dash too"))) + list(` text:style-name="Plain"`, item("", p("plain"), list("", item("", p("plain too"))))), outline, "- dash\n- dash too\n\nplain\n\nplain too"},
		{"the body's lists take the definition of the body", style("One", number+`text:level="1" style:num-format="i" style:num-suffix=")"/>`),
			list(one, item("", p("a"))), levels, "i) a"},
		{"headings count by the outline", "",
			heading(1, "", "Scope") + heading(2, "", "Terms") + heading(3, "", "Plain") + heading(2, "", "Parties") + heading(1, ` text:is-list-header="true"`, "Preface") + heading(1, "", "Price") + heading(2, "", "Tax") +
				heading(1, ` text:restart-numbering="true" text:start-value="7"`, "Annex") + heading(2, "", "Forms") + heading(1, ` text:restart-numbering="true"`, "Index"), outline,
			"# 1 Scope\n\n## 1.1 Terms\n\n### Plain\n\n## 1.2 Parties\n\n# Preface\n\n# 2 Price\n\n## 2.1 Tax\n\n# 7 Annex\n\n## 7.1 Forms\n\n# 1 Index"},
		{"older files put headings into lists", levels,
			list(` text:style-name="Outline"`, item("", heading(1, "", "Scope"), list("", item("", heading(2, "", "Terms"))))) + heading(1, "", "Price") + list(one, item("", heading(1, "", "In a list"))), outline,
			"# 1 Scope\n\n## 1.1 Terms\n\n# 2 Price\n\n# 1. In a list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := extracted(t, openDocumentFile(t, tc.automatic, tc.body, tc.common), officeDocument); got != tc.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// deck builds a PowerPoint file with one slide and the parts that it names by their kind.
func deck(t testing.TB, slide string, parts ...string) []byte {
	relationships, files := `<Relationships>`, []string(nil)
	for i := 0; i < len(parts); i += 2 {
		relationships += fmt.Sprintf(`<Relationship Id="rId%d" Type="x/%s" Target="part%d.xml"/>`, i/2+1, parts[i], i/2+1)
		files = append(files, fmt.Sprintf("ppt/slides/part%d.xml", i/2+1), parts[i+1])
	}
	return archive(t, append(files, "_rels/.rels", rels("ppt/presentation.xml"),
		"ppt/presentation.xml", `<p:presentation xmlns:r="r"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>`,
		"ppt/_rels/presentation.xml.rels", `<Relationships><Relationship Id="rId1" Type="x/slide" Target="slides/slide1.xml"/></Relationships>`,
		"ppt/slides/slide1.xml", `<p:sld><p:cSld><p:spTree>`+slide+`</p:spTree></p:cSld></p:sld>`,
		"ppt/slides/_rels/slide1.xml.rels", relationships+`</Relationships>`)...)
}

func TestSlidesNumberTheirParagraphs(t *testing.T) {
	paragraph := func(level int, bullet, text string) string {
		return fmt.Sprintf(`<a:p><a:pPr lvl="%d">%s</a:pPr><a:r><a:t>%s</a:t></a:r></a:p>`, level, bullet, text)
	}
	numbers := func(scheme string) string { return `<a:buAutoNum type="` + scheme + `"/>` }
	shape := func(paragraphs ...string) string {
		return `<p:sp><p:txBody>` + strings.Join(paragraphs, "") + `</p:txBody></p:sp>`
	}
	got := extracted(t, deck(t, shape(
		paragraph(0, numbers("arabicPeriod"), "one"), `<a:p><a:pPr>`+numbers("arabicPeriod")+`</a:pPr></a:p>`, paragraph(0, numbers("arabicPeriod"), "two"),
		paragraph(1, numbers("alphaLcParenR"), "a"), paragraph(1, numbers("alphaLcParenR"), "b"), paragraph(0, numbers("arabicPeriod"), "three"), paragraph(1, numbers("alphaLcParenR"), "a again"),
		paragraph(0, "", "no number"), paragraph(0, numbers("arabicPeriod"), "one again"),
		paragraph(0, `<a:buAutoNum type="romanUcParenBoth" startAt="4"/>`, "another scheme"), paragraph(0, `<a:buAutoNum type="arabicPlain" startAt="9"/>`, "nine"), paragraph(0, numbers("arabicPeriod"), "last"),
	)+shape(paragraph(0, numbers("arabicPeriod"), "a text of its own"),
		paragraph(0, `<a:buFont typeface="Wingdings"/><a:buChar char="ü"/>`, "done"), paragraph(0, `<a:buFont typeface="Arial"/><a:buChar char="•"/>`, "point"))), officePresentation)
	want := "## Slide 1\n1. one\n2. two\n  a) a\n  b) b\n3. three\n  a) a again\nno number\n1. one again\n(IV) another scheme\n9 nine\n1. last\n1. a text of its own\n- ✓ done\npoint"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
