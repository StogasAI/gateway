package inputfiles

import "strings"

// officeMath writes the formulas of a part, which Word and PowerPoint hold in the same elements, as
// LaTeX with the symbols that the file has. Their bare text would read a/b as ab and x² as x2. A
// formula that is one line of text stays that text.
type officeMath struct {
	blocks *officeBlocks
	// open holds the open elements from the formula itself inwards, and is empty outside of one.
	open []mathElement
	// text is the text of the open formula, latex the same as LaTeX, and built says that they differ.
	text, latex strings.Builder
	built       bool
}

// mathElement is an open element with what stands before and after its text. An element without
// text leaves nothing, unless the notation needs its braces.
type mathElement struct {
	name        string
	before      string
	after       string
	separator   string
	parts       int
	begun, kept bool
}

// mathText escapes the characters that LaTeX reads as notation.
var mathText = strings.NewReplacer(`\`, `\backslash `, "{", `\{`, "}", `\}`, "$", `\$`, "%", `\%`, "&", `\&`, "#", `\#`, "_", `\_`)

// take reports whether a token belongs to a formula, and writes the formula at its end.
func (m *officeMath) take(token xmlToken) bool {
	if len(m.open) == 0 && (token.kind != xmlStart || string(token.name) != "oMath") {
		return false
	}
	switch token.kind {
	case xmlStart:
		m.start(token)
	case xmlText:
		if text := string(token.text); m.open[len(m.open)-1].name == "t" && m.blocks.out.hold(len(text)) {
			m.text.WriteString(text)
			m.write(mathText.Replace(text))
		}
	case xmlEnd:
		if element := m.open[len(m.open)-1]; element.begun || element.kept {
			m.write(element.after)
		}
		if m.open = m.open[:len(m.open)-1]; len(m.open) > 0 {
			break
		}
		if paragraph := m.blocks.paragraph(); paragraph != nil {
			if m.built {
				// Two dollar signs would start another kind of formula.
				if strings.HasSuffix(paragraph.text.String(), "$") {
					paragraph.text.WriteByte(' ')
				}
				paragraph.text.WriteString("$" + strings.TrimSpace(m.latex.String()) + "$")
			} else {
				paragraph.text.WriteString(m.text.String())
			}
		}
		m.text.Reset()
		m.latex.Reset()
		m.built = false
	}
	return true
}

func (m *officeMath) start(token xmlToken) {
	element := mathElement{name: string(token.name)}
	// A property describes the element that holds it, two levels up.
	parent, owner := &mathElement{}, &mathElement{}
	if len(m.open) > 0 {
		parent = &m.open[len(m.open)-1]
	}
	if len(m.open) > 1 {
		owner = &m.open[len(m.open)-2]
	}
	value := mathText.Replace(token.attr("val"))
	switch element.name {
	case "f":
		element.before = `\frac`
	case "num", "den":
		element.before, element.after, element.kept = "{", "}", true
	case "sub":
		element.before, element.after = "_{", "}"
	case "sup":
		element.before, element.after = "^{", "}"
	case "lim":
		element.before, element.after = "^{", "}"
		if parent.name == "limLow" {
			element.before = "_{"
		}
	case "sPre":
		element.before = "{}"
	case "rad":
		element.before = `\sqrt`
	case "deg":
		element.before, element.after = "[", "]"
	case "bar":
		element.before = `\underline`
	case "groupChr":
		element.before = `\underbrace`
	case "acc":
		element.after = "\u0302"
	case "nary":
		element.before = "∫"
	case "fName":
		element.after = " "
	case "d":
		element.before, element.separator, element.after = "(", "|", ")"
	case "m", "eqArr":
		element.before, element.separator, element.after = `\begin{matrix}`, ` \\ `, `\end{matrix}`
	case "mr":
		element.separator = " & "
	case "type":
		// Two lines without a bar, such as a binomial coefficient.
		if owner.name == "f" && value == "noBar" {
			owner.before = `\genfrac{}{}{0pt}{}`
		}
	case "chr":
		switch owner.name {
		case "acc":
			owner.after = value
		case "nary":
			owner.before = value
		case "groupChr":
			// A brace is the usual one. Any other, such as an arrow, stands under the text itself.
			if value != "⏞" && value != "⏟" {
				owner.before = `\underset{` + value + "}"
			}
		}
	case "begChr":
		owner.before = value
	case "sepChr":
		owner.separator = value
	case "endChr":
		owner.after = value
	case "pos":
		if value == "top" {
			owner.before = strings.Replace(owner.before, `\under`, `\over`, 1)
		}
	}
	if element.name == "e" && (parent.name == "rad" || parent.name == "bar" || parent.name == "groupChr") {
		element.before, element.after, element.kept = "{", "}", true
	}
	if element.name == "e" || element.name == "mr" {
		if parent.parts > 0 && parent.separator != "" {
			m.write(parent.separator)
		}
		parent.parts++
	}
	m.open = append(m.open, element)
}

// write adds text to the LaTeX, after what the open elements put before theirs.
func (m *officeMath) write(latex string) {
	add := func(latex string) {
		if m.blocks.out.hold(len(latex)) {
			m.latex.WriteString(latex)
		}
	}
	for i := range m.open {
		if element := &m.open[i]; !element.begun {
			element.begun = true
			m.built = m.built || element.before != "" || element.after != ""
			add(element.before)
		}
	}
	add(latex)
}
