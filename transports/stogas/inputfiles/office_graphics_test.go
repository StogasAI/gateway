package inputfiles

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

func TestFormulasAreLaTeX(t *testing.T) {
	run := func(text string) string { return `<m:r><m:t>` + text + `</m:t></m:r>` }
	in := func(name, content string) string { return `<m:` + name + `>` + content + `</m:` + name + `>` }
	set := func(name string, properties ...string) string {
		out := ""
		for i := 0; i < len(properties); i += 2 {
			out += `<m:` + properties[i] + ` m:val="` + properties[i+1] + `"/>`
		}
		return in(name+"Pr", out)
	}
	e := func(text string) string { return in("e", run(text)) }
	fraction := in("f", in("num", run("a"))+in("den", run("b")))
	formulas := []struct{ name, formula, want string }{
		{"a line of text stays text", run("x+y=1"), "x+y=1"},
		{"fraction", fraction, `$\frac{a}{b}$`},
		{"the quadratic formula", run("x=") + in("f", in("num", run("-b±")+in("rad", set("rad", "degHide", "1")+in("deg", "")+in("e", in("sSup", e("b")+in("sup", run("2")))+run("-4ac"))))+in("den", run("2a"))),
			`$x=\frac{-b±\sqrt{b^{2}-4ac}}{2a}$`},
		{"root with a degree", in("rad", in("deg", run("3"))+e("x")), `$\sqrt[3]{x}$`},
		{"below and above", in("sSubSup", e("x")+in("sub", run("i"))+in("sup", run("2"))), `$x_{i}^{2}$`},
		{"before", in("sPre", in("sub", run("6"))+in("sup", run("14"))+e("C")), `${}_{6}^{14}C$`},
		{"sum", in("nary", set("nary", "chr", "∑")+in("sub", run("i=1"))+in("sup", run("n"))+e("i")), `$∑_{i=1}^{n}i$`},
		{"an integral is the usual sign", in("nary", in("sub", "")+in("sup", "")+e("f")), `$∫f$`},
		{"function and limit", in("func", in("fName", in("limLow", e("lim")+in("lim", run("n→∞"))))+e("n")), `$lim_{n→∞} n$`},
		{"limit above", in("limUpp", e("=")+in("lim", run("def"))), `$=^{def}$`},
		{"brackets", in("d", e("a")+e("b")), `$(a|b)$`},
		{"other brackets", in("d", set("d", "begChr", "{", "sepChr", ";", "endChr", "")+e("a")+e("b")), `$\{a;b$`},
		{"matrix", in("m", in("mr", e("a")+e("b"))+in("mr", e("c")+e("d"))), `$\begin{matrix}a & b \\ c & d\end{matrix}$`},
		{"equations", in("eqArr", e("x=1")+e("y=2")), `$\begin{matrix}x=1 \\ y=2\end{matrix}$`},
		{"binomial", in("d", in("e", in("f", set("f", "type", "noBar")+in("num", run("n"))+in("den", run("k"))))), `$(\genfrac{}{}{0pt}{}{n}{k})$`},
		{"accents", in("acc", e("x")) + in("acc", set("acc", "chr", "̃")+e("y")), "$x\u0302y\u0303$"},
		{"bars", in("bar", e("x")) + in("bar", set("bar", "pos", "top")+e("y")), `$\underline{x}\overline{y}$`},
		{"braces", in("groupChr", e("x")) + in("groupChr", set("groupChr", "chr", "⏞", "pos", "top")+e("y")) + in("groupChr", set("groupChr", "chr", "→", "pos", "top")+e("z")), `$\underbrace{x}\overbrace{y}\overset{→}{z}$`},
		{"characters of the notation", run("50% &amp; $_{1}") + fraction, `$50\% \& \$\_\{1\}\frac{a}{b}$`},
		{"empty parts keep the braces that a fraction needs", in("f", in("num", "")+in("den", run("b"))), `$\frac{}{b}$`},
		{"several formulas", fraction + `</m:oMath><m:oMath>` + fraction + `</m:oMath><m:oMath>` + run("+c"), `$\frac{a}{b}$ $\frac{a}{b}$+c`},
	}
	for _, tc := range formulas {
		t.Run(tc.name, func(t *testing.T) {
			if got := extracted(t, word(t, `<w:p><w:r><w:t xml:space="preserve">With </w:t></w:r><m:oMath>`+tc.formula+`</m:oMath><w:r><w:t>.</w:t></w:r></w:p>`), officeDocument); got != "With "+tc.want+"." {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	// PowerPoint holds formulas in the same elements, and a tracked deletion can cut one.
	slide := `<p:sp><p:txBody><a:p><mc:AlternateContent><mc:Choice><a14:m><m:oMathPara><m:oMath>` + fraction + `</m:oMath></m:oMathPara></a14:m></mc:Choice><mc:Fallback><a:r><a:t>picture</a:t></a:r></mc:Fallback></mc:AlternateContent></a:p></p:txBody></p:sp>`
	if got := extracted(t, deck(t, slide), officePresentation); got != "## Slide 1\n$\\frac{a}{b}$" {
		t.Fatalf("a slide's formula is %q", got)
	}
	if got := extracted(t, word(t, `<w:p><m:oMath>`+run("a")+`<w:del>`+run("b")+`</w:del>`+run("c")+`</m:oMath></w:p>`), officeDocument); got != "ac" {
		t.Fatalf("a formula with a deletion is %q", got)
	}
}

// chartPart builds a chart in the format of 2007.
func chartPart(content string) string {
	return `<c:chartSpace><c:chart>` + content + `</c:chart></c:chartSpace>`
}

// points builds the kept values of a chart, from index 0. An empty one is a gap.
func points(cache, format string, values ...string) string {
	var out strings.Builder
	out.WriteString(`<c:` + cache + `>`)
	if format != "" {
		out.WriteString(`<c:formatCode>` + format + `</c:formatCode>`)
	}
	for i, value := range values {
		if value != "" {
			fmt.Fprintf(&out, `<c:pt idx="%d"><c:v>%s</c:v></c:pt>`, i, value)
		}
	}
	out.WriteString(`</c:` + cache + `>`)
	return out.String()
}

func TestChartsAreTables(t *testing.T) {
	name := func(text string) string {
		return `<c:tx><c:strRef><c:f>Sheet1!$B$1</c:f>` + points("strCache", "", text) + `</c:strRef></c:tx>`
	}
	rich := func(text string) string {
		return `<c:title><c:tx><c:rich><a:p><a:r><a:t>` + text + `</a:t></a:r></a:p></c:rich></c:tx></c:title>`
	}
	quarters := `<c:cat><c:strRef>` + points("strCache", "", "Q1", "Q2", "Q3") + `</c:strRef></c:cat>`
	values := func(format string, values ...string) string {
		return `<c:val><c:numRef><c:f>Sheet1!$B$2:$B$4</c:f>` + points("numCache", format, values...) + `</c:numRef></c:val>`
	}
	series := func(content ...string) string { return `<c:ser>` + strings.Join(content, "") + `</c:ser>` }
	for _, tc := range []struct{ name, chart, want string }{
		{"titles, axes and series with the same labels",
			chartPart(rich("Sales | 2026") + `<c:plotArea><c:barChart>` + series(name("North"), quarters, values("General", "8.1999999999999993", "3.2", "")) + series(name("South"), quarters, values("0.0%", "1", "", "0.25")) +
				`</c:barChart><c:catAx>` + rich("Quarter") + `</c:catAx><c:valAx>` + rich("Euros") + `</c:valAx></c:plotArea>`),
			"Sales | 2026\n\nEuros\n\n| Quarter | North | South |\n| --- | --- | --- |\n| Q1 | 8.2 | 1 |\n| Q2 | 3.2 |  |\n| Q3 |  | 0.25 |"},
		{"a title that is linked to a cell", chartPart(`<c:title><c:tx><c:strRef>` + points("strCache", "", "Linked") + `</c:strRef></c:tx></c:title><c:pieChart>` + series(values("", "1")) + `</c:pieChart>`),
			"Linked\n\n|  |  |\n| --- | --- |\n|  | 1 |"},
		{"dates, as values and as labels, with a format of one point", `<c:chartSpace><c:date1904 val="0"/><c:chart><c:lineChart>` +
			series(name("Due"), `<c:cat><c:numRef>`+points("numCache", "m/d/yyyy", "46082", "46083")+`</c:numRef></c:cat>`,
				`<c:val><c:numRef><c:numCache><c:formatCode>General</c:formatCode><c:pt idx="0"><c:v>12</c:v></c:pt><c:pt idx="1" formatCode="yyyy"><c:v>46082</c:v></c:pt></c:numCache></c:numRef></c:val>`) + `</c:lineChart></c:chart></c:chartSpace>`,
			"|  | Due |\n| --- | --- |\n| 2026-03-01 | 12 |\n| 2026-03-02 | 2026-03-01 |"},
		{"the dates of old Macs", `<c:chartSpace><c:date1904/><c:chart><c:lineChart>` + series(values("yyyy-mm-dd", "44620")) + `</c:lineChart></c:chart></c:chartSpace>`, "|  |  |\n| --- | --- |\n|  | 2026-03-01 |"},
		{"labels of several levels", chartPart(`<c:barChart>` + series(name("Sales"), `<c:cat><c:multiLvlStrRef><c:multiLvlStrCache><c:lvl><c:pt idx="0"><c:v>Q1</c:v></c:pt><c:pt idx="1"><c:v>Q2</c:v></c:pt><c:pt idx="2"><c:v>Q1</c:v></c:pt></c:lvl>`+
			`<c:lvl><c:pt idx="0"><c:v>2025</c:v></c:pt><c:pt idx="2"><c:v>2026</c:v></c:pt></c:lvl></c:multiLvlStrCache></c:multiLvlStrRef></c:cat>`, values("", "1", "2", "3")) + `</c:barChart>`),
			"|  | Sales |\n| --- | --- |\n| 2025 Q1 | 1 |\n| 2025 Q2 | 2 |\n| 2026 Q1 | 3 |"},
		{"points with sizes, and series with labels of their own", chartPart(`<c:bubbleChart>` +
			series(name("A"), `<c:xVal><c:numLit>`+points("x", "", "1.5", "2")+`</c:numLit></c:xVal>`, `<c:yVal><c:numLit><c:pt idx="0"><c:v>10</c:v></c:pt></c:numLit></c:yVal>`, `<c:bubbleSize><c:numLit><c:pt idx="0"><c:v>7</c:v></c:pt></c:numLit></c:bubbleSize>`) +
			series(name("B"), `<c:xVal><c:strRef>`+points("strCache", "", "2E3")+`</c:strRef></c:xVal>`, `<c:yVal><c:numLit><c:pt idx="0"><c:v>2E3</c:v></c:pt></c:numLit></c:yVal>`) + `</c:bubbleChart>`),
			"|  | A | A (size) |\n| --- | --- | --- |\n| 1.5 | 10 | 7 |\n| 2 |  |  |\n\n|  | B |\n| --- | --- |\n| 2E3 | 2000 |"},
		{"what a chart hides or repeats stays out", chartPart(`<c:autoTitleDeleted val="1"/><c:barChart>` + series(name("Sales"), `<c:dLbls><c:dLbl><c:tx><c:rich><a:p><a:r><a:t>label</a:t></a:r></a:p></c:rich></c:tx></c:dLbl></c:dLbls>`, values("", "1")) +
			`<c:extLst><c15:filteredBarSeries>` + series(name("Hidden"), values("", "2")) + `</c15:filteredBarSeries></c:extLst></c:barChart>`), "|  | Sales |\n| --- | --- |\n|  | 1 |"},
		{"the format of newer kinds of charts", `<cx:chartSpace><cx:chartData><cx:data id="0"><cx:strDim type="cat"><cx:f>A</cx:f><cx:lvl ptCount="2"><cx:pt idx="0">Start</cx:pt><cx:pt idx="1">1.50</cx:pt></cx:lvl></cx:strDim><cx:strDim type="entityId"><cx:lvl><cx:pt idx="0">c0ffee</cx:pt></cx:lvl></cx:strDim>` +
			`<cx:numDim type="val"><cx:f>B</cx:f><cx:lvl ptCount="2" formatCode="Standard"><cx:pt idx="0">13</cx:pt><cx:pt idx="1">-5.2000000000000002</cx:pt></cx:lvl></cx:numDim></cx:data><cx:data id="1"><cx:numDim type="val"><cx:lvl><cx:pt idx="0">1</cx:pt></cx:lvl></cx:numDim></cx:data></cx:chartData>` +
			`<cx:chart><cx:title><cx:tx><cx:txData><cx:v>Waterfall</cx:v></cx:txData></cx:tx></cx:title><cx:plotArea><cx:plotAreaRegion><cx:series layoutId="waterfall"><cx:tx><cx:txData><cx:f>C</cx:f><cx:v>Change</cx:v></cx:txData></cx:tx><cx:dataId val="0"/></cx:series>` +
			`<cx:series><cx:dataId val="9"/></cx:series></cx:plotAreaRegion></cx:plotArea></cx:chart></cx:chartSpace>`,
			"Waterfall\n\n|  | Change |\n| --- | --- |\n| Start | 13 |\n| 1.50 | -5.2 |\n\n|  |  |\n| --- | --- |\n|  | 1 |"},
		{"a chart without data", chartPart(rich("Empty")), "Empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `<w:p><w:r><w:t>Before.</w:t></w:r></w:p><w:p><w:r><w:drawing><c:chart r:id="rId1"/></w:drawing></w:r></w:p>`
			if got := extracted(t, linked(t, body, "chart", tc.chart), officeDocument); got != "Before.\n\n"+tc.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestDiagramsAreLists(t *testing.T) {
	point := func(id, kind, text string) string {
		return `<dgm:pt modelId="` + id + `" type="` + kind + `"><dgm:t><a:bodyPr/><a:p><a:r><a:t>` + text + `</a:t></a:r></a:p></dgm:t></dgm:pt>`
	}
	link := func(from, to string, order int) string {
		return fmt.Sprintf(`<dgm:cxn modelId="x" srcId="%s" destId="%s" srcOrd="%d"/>`, from, to, order)
	}
	data := `<dgm:dataModel><dgm:ptLst><dgm:pt modelId="0" type="doc"/>` + strings.Replace(point("1", "node", "Manager"), ` type="node"`, "", 1) + point("2", "asst", "Assistant") + point("3", "node", "Sales") +
		// Shapes without a role of their own, such as an arrow between two others.
		point("4", "sibTrans", "arrow") + point("5", "pres", "Manager") + `<dgm:pt modelId="6"><dgm:t><a:p><a:r><a:t>Two</a:t></a:r><a:br/><a:r><a:t>lines</a:t></a:r></a:p><a:p><a:fld><a:t>and more</a:t></a:fld></a:p></dgm:t></dgm:pt>` +
		`</dgm:ptLst><dgm:cxnLst>` + link("0", "1", 0) + link("0", "6", 1) + link("1", "3", 1) + link("1", "2", 0) +
		// A link that is not one of the list, one to a shape that is missing, and a loop.
		`<dgm:cxn type="presOf" srcId="1" destId="5"/>` + link("1", "9", 2) + link("3", "1", 0) + `</dgm:cxnLst><dgm:extLst><a:ext><a:t>drawing</a:t></a:ext></dgm:extLst></dgm:dataModel>`
	want := "- Manager\n  - Assistant\n  - Sales\n- Two lines and more"
	if got := extracted(t, linked(t, `<w:p><w:r><w:drawing><dgm:relIds r:dm="rId1" r:lo="rId2"/></w:drawing></w:r></w:p>`, "diagramData", data), officeDocument); got != want {
		t.Fatalf("Word: got\n%s\nwant\n%s", got, want)
	}
	if got := extracted(t, deck(t, `<p:graphicFrame><dgm:relIds r:dm="rId1"/></p:graphicFrame>`, "diagramData", data), officePresentation); got != "## Slide 1\n"+want {
		t.Fatalf("PowerPoint: got\n%s\nwant\n%s", got, want)
	}
}

// A sheet's drawing holds its text boxes and diagrams. Its charts show cells, which the text has.
func TestSheetsShowTheirTextBoxes(t *testing.T) {
	data := workbook(t, "", `<row><c><v>8.1999999999999993</v></c><c><v>1E-3</v></c><c><v>12345678901234567890</v></c><c><v>0.30000000000000004</v></c><c><v>1.0000000000000001E-9</v></c><c><v>2.5E+22</v></c><c t="str"><v>1E3</v></c></row>`,
		"xl/worksheets/_rels/sheet1.xml.rels", `<Relationships><Relationship Id="rId1" Type="x/drawing" Target="../drawings/drawing1.xml"/></Relationships>`,
		"xl/drawings/drawing1.xml", `<xdr:wsDr><xdr:sp><xdr:txBody><a:p><a:r><a:t>Check these numbers.</a:t></a:r></a:p></xdr:txBody></xdr:sp><xdr:graphicFrame><c:chart r:id="rId1"/></xdr:graphicFrame></xdr:wsDr>`,
		"xl/drawings/_rels/drawing1.xml.rels", `<Relationships><Relationship Id="rId1" Type="x/chart" Target="../charts/chart1.xml"/></Relationships>`,
		"xl/charts/chart1.xml", chartPart(`<c:title><c:tx><c:rich><a:p><a:r><a:t>Repeated</a:t></a:r></a:p></c:rich></c:tx></c:title>`))
	if got, want := extracted(t, data, officeSpreadsheet), "## Data\n8.2,0.001,12345678901234567890,0.3,1e-09,2.5e+22,1E3\n\nCheck these numbers."; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestWordShowsWhatAReaderSees(t *testing.T) {
	run := func(content string) string { return `<w:r>` + content + `</w:r>` }
	text := func(text string) string { return run(`<w:t xml:space="preserve">` + text + `</w:t>`) }
	in := func(font, text string) string {
		return run(`<w:rPr><w:rFonts w:ascii="` + font + `"/></w:rPr><w:t>` + text + `</w:t>`)
	}
	p := func(content ...string) string { return `<w:p>` + strings.Join(content, "") + `</w:p>` }
	drop := func(letter string) string {
		return p(`<w:pPr><w:pStyle w:val="Capital"/><w:framePr w:dropCap="drop" w:lines="3"/></w:pPr>`, text(letter))
	}
	for _, tc := range []struct{ name, body, want string }{
		{"symbol fonts", p(text("if a "), run(`<w:sym w:font="Symbol" w:char="F0DE"/>`), text(" b, "), in("Wingdings", "\uf0fc"), in("Symbol", "a"), run(`<w:sym w:font="Unknown" w:char="F0DE"/>`)), "if a ⇒ b, ✓α"},
		{"form fields", p(run(`<w:fldChar w:fldCharType="begin"><w:ffData><w:checkBox><w:default w:val="0"/><w:checked/></w:checkBox></w:ffData></w:fldChar>`), text(" Yes "),
			run(`<w:fldChar><w:ffData><w:checkBox><w:default w:val="1"/><w:checked w:val="0"/></w:checkBox></w:ffData></w:fldChar>`), text(" No "),
			run(`<w:fldChar><w:ffData><w:ddList><w:result w:val="1"/><w:default w:val="0"/><w:listEntry w:val="red"/><w:listEntry w:val="blue"/></w:ddList></w:ffData></w:fldChar>`), text(" "),
			run(`<w:fldChar><w:ffData><w:ddList><w:listEntry w:val="small"/><w:listEntry w:val="large"/></w:ddList></w:ffData></w:fldChar>`)), "☒ Yes ☐ No blue small"},
		{"readings above words", p(run(`<w:ruby><w:rt>`+text("かんじ")+`</w:rt><w:rubyBase>`+text("漢字")+`</w:rubyBase></w:ruby>`), text("です")), "漢字(かんじ)です"},
		{"WordArt", p(run(`<w:pict><v:shape><v:textpath string="DRAFT"/></v:shape></w:pict>`)), "DRAFT"},
		{"hyphens that do not break", p(text("COVID"), run(`<w:noBreakHyphen/>`), text("19")), "COVID-19"},
		{"a drop capital", drop("O") + `<w:bookmarkStart/>` + p(`<w:pPr><w:outlineLvl w:val="1"/></w:pPr>`, text("nce upon a time.")) + p(text("Next.")), "## Once upon a time.\n\nNext."},
		{"a drop capital before a table, in a cell and at the end", drop("A") + `<w:tbl><w:tr><w:tc>` + drop("B") + `</w:tc><w:tc>` + p(text("c")) + `</w:tc></w:tr></w:tbl>` + drop("D"), "A\n\n| B | c |\n| --- | --- |\n\nD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := extracted(t, word(t, tc.body), officeDocument); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	slide := `<p:sp><p:txBody><a:p><a:r><a:rPr><a:latin typeface="Symbol"/></a:rPr><a:t>a</a:t></a:r><a:r><a:rPr><a:sym typeface="Wingdings"/></a:rPr><a:t>ü` + "\uf0e8" + `</a:t></a:r><a:r><a:t>b` + "\uf0e8" + `</a:t></a:r></a:p></p:txBody></p:sp>`
	if got, want := extracted(t, deck(t, slide), officePresentation), "## Slide 1\nαü→b\uf0e8"; got != want {
		t.Fatalf("a slide's symbols are %q, want %q", got, want)
	}
}

func TestOpenDocumentShowsWhatItEmbeds(t *testing.T) {
	object := func(name string) string {
		return `<draw:frame><draw:object xlink:href="./` + name + `"/><svg:title>Alternative</svg:title><svg:desc>text</svg:desc></draw:frame>`
	}
	chart := `<office:document-content><office:automatic-styles><style:style><style:chart-properties><chart:label-separator><text:p>;</text:p></chart:label-separator></style:chart-properties></style:style></office:automatic-styles>` +
		`<office:body><office:chart><chart:chart><chart:title><text:p>Sales</text:p></chart:title><table:table><table:table-header-rows><table:table-row><table:table-cell><text:p/></table:table-cell><table:table-cell><text:p>North</text:p></table:table-cell></table:table-row></table:table-header-rows>` +
		`<table:table-rows><table:table-row><table:table-cell><text:p>Q1</text:p></table:table-cell><table:table-cell office:value-type="float" office:value="9.1"><text:p>9.1</text:p></table:table-cell></table:table-row></table:table-rows></table:table></chart:chart></office:chart></office:body></office:document-content>`
	formula := `<math:math><math:semantics><math:mi>a</math:mi><math:annotation math:encoding="StarMath 5.0"> a over b </math:annotation></math:semantics></math:math>`
	body := `<text:p>By <text:title>The title</text:title>, where ` + object("Object 1") + ` holds.</text:p><text:p>` + object("Object 2") + object("Object 3") + object("Object 4") + `</text:p>` +
		`<text:p><text:ruby><text:ruby-base>漢字</text:ruby-base><text:ruby-text>かんじ</text:ruby-text></text:ruby></text:p>`
	got := extracted(t, openDocumentFile(t, "", body, "", "Object 1/content.xml", formula, "Object 2/content.xml", chart, "Object 4/content.xml", `<office:document-content><office:body>`), officeDocument)
	if want := "By The title, where a over b holds.\n\nSales\n\n|  | North |\n| --- | --- |\n| Q1 | 9.1 |\n\n漢字(かんじ)"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Office and LibreOffice write UTF-8. Other programs write what XML allows them.
func TestOfficePartsCanHaveOtherEncodings(t *testing.T) {
	document := func(name string) string {
		return strings.Replace(wordOpen, `encoding="UTF-8"`, `encoding="`+name+`"`, 1) + `<w:p><w:r><w:t>Größe – 5 €</w:t></w:r></w:p>` + wordClose
	}
	ascii := strings.NewReplacer("ö", "&#246;", "ß", "&#xDF;", "–", "&#8211;", "€", "&#x20AC;")
	for name, tc := range map[string]struct {
		encoding encoding.Encoding
		text     string
		want     error
	}{
		"Windows-1252":          {charmap.Windows1252, document("Windows-1252"), nil},
		"US-ASCII":              {nil, ascii.Replace(document("us-ascii")), nil},
		"ISO-8859-1":            {charmap.ISO8859_1, strings.NewReplacer("–", "&#8211;", "€", "&#x20AC;").Replace(document("ISO-8859-1")), nil},
		"UTF-16, small end":     {unicode.UTF16(unicode.LittleEndian, unicode.UseBOM), document("UTF-16"), nil},
		"UTF-16, big end":       {unicode.UTF16(unicode.BigEndian, unicode.UseBOM), document("UTF-16"), nil},
		"UTF-8 with a mark":     {unicode.UTF8BOM, document("utf-8"), nil},
		"no declaration":        {nil, document("UTF-8")[strings.Index(document("UTF-8"), "?>")+2:], nil},
		"an unknown one":        {nil, document("x-unknown"), errOfficeUnreadable},
		"another than declared": {charmap.Windows1252, document("UTF-8"), errOfficeUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			data := tc.text
			if tc.encoding != nil {
				var err error
				if data, err = tc.encoding.NewEncoder().String(data); err != nil {
					t.Fatal(err)
				}
			}
			got, err := extractOffice(archive(t, "_rels/.rels", rels("word/document.xml"), "word/document.xml", data), officeDocument, nil)
			if err != tc.want || err == nil && got != "Größe – 5 €" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestOfficeFilesWithoutTextSayWhy(t *testing.T) {
	encrypted := `<manifest:manifest><manifest:file-entry manifest:full-path="content.xml"><manifest:encryption-data/></manifest:file-entry></manifest:manifest>`
	media := []string{"word/media/image1.png", "PNG"}
	paragraph := `<w:p><w:r><w:t>Hello</w:t></w:r></w:p>`
	utf16 := func(text string) string {
		out, _ := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().String(text)
		return out
	}
	for _, tc := range []struct {
		name string
		data []byte
		kind officeKind
		want error
	}{
		{"a Word file with a password", []byte(oldOffice + strings.Repeat("\x00", 64) + utf16("EncryptionInfo") + utf16("EncryptedPackage")), officeDocument, errPassword},
		{"a Word file of before 2007", []byte(oldOffice + strings.Repeat("\x00", 64) + utf16("WordDocument")), officeDocument, errOfficeUnreadable},
		{"an OpenDocument file with a password", archive(t, "content.xml", "\x93\x01garbage", "META-INF/manifest.xml", encrypted), officeDocument, errPassword},
		{"an OpenDocument file that is broken", archive(t, "content.xml", "\x93\x01garbage", "META-INF/manifest.xml", strings.Replace(encrypted, "<manifest:encryption-data/>", "", 1)), officeDocument, errOfficeUnreadable},
		{"a scan", word(t, `<w:p><w:r><w:drawing/></w:r></w:p>`, media...), officeDocument, errOfficePictures},
		{"a scan as slides", deck(t, `<p:pic/>`, "image", "PNG"), officePresentation, nil},
		{"pictures and text", word(t, paragraph, media...), officeDocument, nil},
		{"an empty file", word(t, ""), officeDocument, nil},
	} {
		if _, err := extractOffice(tc.data, tc.kind, nil); err != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	slides := archive(t, "_rels/.rels", rels("ppt/presentation.xml"), "ppt/presentation.xml", `<p:presentation xmlns:r="r"><p:sldIdLst><p:sldId r:id="rId1"/></p:sldIdLst></p:presentation>`,
		"ppt/_rels/presentation.xml.rels", `<Relationships><Relationship Id="rId1" Type="x/slide" Target="slides/slide1.xml"/></Relationships>`, "ppt/slides/slide1.xml", `<p:sld><p:pic/></p:sld>`, "ppt/media/image1.png", "PNG")
	if _, err := extractOffice(slides, officePresentation, nil); err != errOfficePictures {
		t.Errorf("slides of pictures: got %v", err)
	}
}

// A file's text is worth more than a chart of it that cannot be read, but no chart may take the file past
// its bounds. A few kilobytes can ask for far more than they hold: a square table, a name or a label that
// repeats, a part that is shown again and again.
func TestGraphicsStayWithinBounds(t *testing.T) {
	show := `<w:p><w:r><w:t>Text.</w:t></w:r><w:r><w:drawing><c:chart r:id="rId1"/></w:drawing></w:r></w:p>`
	for name, chart := range map[string]string{
		"broken":  `<c:chartSpace><c:chart>`,
		"unknown": `<html/>`,
	} {
		if got := extracted(t, linked(t, show, "chart", chart), officeDocument); got != "Text." {
			t.Errorf("a chart that is %s: %q", name, got)
		}
	}
	if got := extracted(t, linked(t, show, "image", "PNG"), officeDocument); got != "Text." {
		t.Errorf("a chart that is a picture: %q", got)
	}
	var wide, shared, named strings.Builder
	named.WriteString(`<cx:series><cx:tx><cx:v>` + strings.Repeat("n", 1<<20) + `</cx:v></cx:tx>`)
	for i := range 40000 {
		fmt.Fprintf(&wide, `<c:ser><c:val><c:numLit><c:pt idx="%d"><c:v>1</c:v></c:pt></c:numLit></c:val></c:ser>`, i)
		fmt.Fprintf(&shared, `<cx:data id="%d"/>`, i)
		fmt.Fprintf(&named, `<cx:dataId val="%d"/>`, i)
	}
	outer := `<c:ser><c:cat><c:multiLvlStrRef><c:lvl/><c:lvl><c:pt idx="0"><c:v>` + strings.Repeat("n", 1<<20) + `</c:v></c:pt></c:lvl></c:multiLvlStrRef></c:cat>` + `<c:val>` + points("numLit", "", strings.Split(strings.Repeat("1,", 40000), ",")...) + `</c:val></c:ser>`
	label := `<w:numbering><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/><w:lvlText w:val="` + strings.Repeat("n", 1<<10) + `"/></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>`
	item := `<w:p><w:pPr><w:numPr><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>x</w:t></w:r></w:p>`
	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{
		{"a table of as many rows as series", linked(t, show, "chart", chartPart(wide.String())), errOfficeTooLarge},
		{"a name of many series", linked(t, show, "chart", `<cx:chartSpace>`+shared.String()+named.String()+`</cx:series></cx:chartSpace>`), errOfficeTooLarge},
		{"an outer label of many points", linked(t, show, "chart", chartPart(outer)), errOfficeTooLarge},
		{"a chart that is shown again and again", linked(t, strings.Repeat(show, 40000), "chart", chartPart("")), errOfficeTooLarge},
		{"a label of many items", linked(t, strings.Repeat(item, 40000), "numbering", label), errOfficeTooLarge},
		{"the sample of a format", linked(t, `<w:p/>`, "numbering", `<w:numbering><w:abstractNum><w:lvl><w:numFmt w:val="custom" w:format="`+strings.Repeat("a, ", 4<<20)+`..."/></w:lvl></w:abstractNum></w:numbering>`), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			if _, err := extractOffice(tc.data, officeDocument, nil); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			taken := time.Since(start)
			runtime.ReadMemStats(&after)
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 512<<20 || taken > 20*time.Second {
				t.Fatalf("allocated %d MiB in %v", allocated>>20, taken)
			}
		})
	}
	euros := strings.Replace(wordOpen, `encoding="UTF-8"`, `encoding="windows-1252"`, 1) + `<!--` + strings.Repeat("\x80", 11<<20) + `-->` + wordClose
	if _, err := extractOffice(archive(t, "_rels/.rels", rels("word/document.xml"), "word/document.xml", euros), officeDocument, nil); err != errOfficeTooLarge {
		t.Errorf("a part that grows as UTF-8: got %v", err)
	}
	// The gateway's own bound on what it holds ends the file, wherever it is met.
	capacity := errors.New("capacity")
	data := linked(t, show, "chart", chartPart(`<c:ser><c:val>`+points("numLit", "", "1", "2")+`</c:val></c:ser>`))
	asked := 0
	if _, err := extractOffice(data, officeDocument, func(int) error { asked++; return nil }); err != nil {
		t.Fatal(err)
	}
	for refused := 1; refused <= asked; refused++ {
		n := 0
		if _, err := extractOffice(data, officeDocument, func(int) error {
			if n++; n == refused {
				return capacity
			}
			return nil
		}); !errors.Is(err, capacity) {
			t.Fatalf("the refusal %d of %d: got %v", refused, asked, err)
		}
	}
}
