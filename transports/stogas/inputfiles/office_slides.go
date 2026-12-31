package inputfiles

import (
	"slices"
	"strconv"
	"strings"
)

// presentation reads a PowerPoint file: each slide in the order of the slide list, with its
// speaker notes.
func (r *officeReader) presentation(name string, main *officeXML) error {
	relationships, err := r.relationships(name)
	if err != nil {
		return err
	}
	var slides []string
	err = main.each(func(token xmlToken) error {
		if start := token; start.kind == xmlStart && string(start.name) == "sldId" {
			if relationship, found := relationships[start.prefixed("id")]; found && relationship.kind == "slide" {
				slides = append(slides, relationship.target)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, slide := range slides {
		r.out.title("Slide " + strconv.Itoa(i+1))
		part, err := r.required(slide)
		if err != nil {
			return err
		}
		blocks := &officeBlocks{out: &r.out, emit: func(text string, _ bool) { r.out.line(text) }}
		if err := r.slidePart(slide, part, blocks, "sldNum", "dt", "ftr"); err != nil {
			return err
		}
		own, err := r.relationships(slide)
		if err != nil {
			return err
		}
		notes := related(own, "notesSlide")
		if part, err = r.part(notes); err != nil {
			return err
		}
		if part == nil {
			continue
		}
		first := true
		blocks.emit = func(text string, _ bool) {
			if first {
				r.out.line("Notes:")
				first = false
			}
			r.out.line(text)
		}
		// A notes page repeats the slide's image, number, date, header and footer.
		if err := r.slidePart(notes, part, blocks, "sldNum", "sldImg", "dt", "ftr", "hdr"); err != nil {
			return err
		}
	}
	return nil
}

// slidePart reads the paragraphs, tables, charts and diagrams of a slide, a notes page or a sheet's
// drawing, except the placeholders of the types that are left out, and the charts where those are.
func (r *officeReader) slidePart(name string, part *officeXML, blocks *officeBlocks, leaveOut ...string) error {
	formula := officeMath{blocks: blocks}
	inText := false
	// The depth of the shape that is being read.
	shape := 0
	// font is the symbol font of the open run, symbols the one that has only the private characters of
	// the run, and bullets that of the open paragraph's bullet.
	var font, symbols, bullets *symbolFont
	// count numbers the paragraphs of the open text as levels says, and numbered says that the open
	// paragraph has a number.
	var count listCount
	var levels [listLevels]listLevel
	numbered := false
	return part.each(func(token xmlToken) error {
		if formula.take(token) {
			return nil
		}
		switch token.kind {
		case xmlStart:
			switch element := string(token.name); element {
			case "Fallback":
				return part.skip()
			case "sp":
				shape = part.depth
			case "ph":
				// A shape names its placeholder before its text.
				if shape > 0 && slices.Contains(leaveOut, token.attr("type")) {
					rest := shape
					shape = 0
					return part.leave(rest)
				}
			case "txBody":
				count = listCount{}
			case "p":
				blocks.startParagraph()
				numbered, bullets = false, nil
			case "pPr":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.level = min(max(token.number("lvl", 0), 0), listLevels-1)
				}
			case "buFont":
				bullets = symbolFonts[strings.ToLower(token.attr("typeface"))]
			case "buChar":
				// Most bullets come from the layout, so only one that says something is shown.
				if label := bullets.bullet(token.attr("char")); label != "-" && blocks.paragraph() != nil {
					blocks.paragraph().label = label
				}
			case "buAutoNum":
				if paragraph := blocks.paragraph(); paragraph != nil {
					level := slideNumbers(token.attr("type"), paragraph.level, token.number("startAt", 1))
					if numbered = true; levels[paragraph.level] != level {
						levels[paragraph.level], count.counted[paragraph.level] = level, false
					}
				}
			case "r", "fld":
				font, symbols = nil, nil
			case "latin":
				font = symbolFonts[strings.ToLower(token.attr("typeface"))]
			case "sym":
				symbols = symbolFonts[strings.ToLower(token.attr("typeface"))]
			case "t":
				inText = true
			case "br":
				blocks.text("\n")
			case "chart", "relIds":
				if !slices.Contains(leaveOut, element) {
					return r.graphic(name, token, blocks)
				}
			case "tbl":
				blocks.startTable()
			case "tc":
				blocks.startCell()
			}
		case xmlText:
			switch {
			case !inText:
			case font != nil:
				blocks.text(font.text(string(token.text)))
			case symbols != nil:
				blocks.text(strings.Map(func(character rune) rune {
					if character >= 0xF000 && character <= 0xF0FF {
						return symbols.character(character)
					}
					return character
				}, string(token.text)))
			default:
				blocks.bytes(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "sp":
				shape = 0
			case "t":
				inText = false
			case "p":
				// An empty paragraph shows no number and does not count.
				if paragraph := blocks.paragraph(); paragraph != nil && strings.TrimSpace(paragraph.text.String()) != "" {
					if numbered {
						paragraph.label = count.next(&levels, paragraph.level)
					} else {
						clear(count.counted[paragraph.level:])
					}
				}
				blocks.endParagraph()
			case "tc":
				blocks.endCell()
			case "tr":
				blocks.endRow()
			case "tbl":
				blocks.endTable()
			}
		}
		return r.out.err
	})
}

// slideNumbers returns the level of a list that numbers as a scheme says, such as alphaLcParenR for a),
// b) and c).
func slideNumbers(scheme string, level, start int) listLevel {
	numbers := listLevel{format: "decimal", start: start, restart: -1}
	for prefix, format := range map[string]string{"alphaLc": "lowerLetter", "alphaUc": "upperLetter", "romanLc": "lowerRoman", "romanUc": "upperRoman"} {
		if strings.HasPrefix(scheme, prefix) {
			numbers.format = format
		}
	}
	number := string(rune(levelMark + level + 1))
	switch {
	case strings.HasSuffix(scheme, "ParenBoth"):
		numbers.text = "(" + number + ")"
	case strings.HasSuffix(scheme, "ParenR"):
		numbers.text = number + ")"
	case strings.HasSuffix(scheme, "Plain"):
		numbers.text = number
	default:
		numbers.text = number + "."
	}
	return numbers
}
