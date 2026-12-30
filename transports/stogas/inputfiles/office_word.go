package inputfiles

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// wordDocument reads a Word document: its page headers, its body, the footnotes and endnotes that
// the body refers to, and its page footers. Comments are left out.
func (r *officeReader) wordDocument(body *officeXML, relationships map[string]officeRelationship) error {
	styles, err := r.wordStyles(related(relationships, "styles"))
	if err != nil {
		return err
	}
	blocks := &officeBlocks{out: &r.out}
	if err := r.wordMargins("Header", relationships, blocks, styles); err != nil {
		return err
	}
	if err := r.wordPart(body, blocks, styles, false, ""); err != nil {
		return err
	}
	for _, notes := range []struct{ kind, mark string }{{"footnotes", ""}, {"endnotes", "e"}} {
		part, err := r.part(related(relationships, notes.kind))
		if err != nil {
			return err
		}
		if part == nil {
			continue
		}
		if err := r.wordPart(part, blocks, styles, true, notes.mark); err != nil {
			return err
		}
	}
	return r.wordMargins("Footer", relationships, blocks, styles)
}

// wordMargins writes the page headers or the page footers, which are parts of their own.
func (r *officeReader) wordMargins(label string, relationships map[string]officeRelationship, blocks *officeBlocks, styles map[string]wordStyle) error {
	kind := strings.ToLower(label)
	names := make(map[string]bool)
	for _, relationship := range relationships {
		if relationship.kind == kind {
			names[relationship.target] = true
		}
	}
	// header2.xml comes before header10.xml.
	ordered := slices.SortedFunc(maps.Keys(names), func(a, b string) int {
		return cmp.Or(len(a)-len(b), strings.Compare(a, b))
	})
	for _, name := range ordered {
		part, err := r.part(name)
		if err != nil {
			return err
		}
		if part == nil {
			continue
		}
		var lines []string
		blocks.emit = func(text string, _ bool) { lines = append(lines, text) }
		err = r.wordPart(part, blocks, styles, false, "")
		blocks.emit = nil
		if err != nil {
			return err
		}
		r.margin(label, lines)
	}
	return nil
}

// margin writes a page header or footer under its label. It can hold what no other line says,
// such as the sender of a letter or a contract's number. Sections and page styles hold copies of
// it, so each text is written once.
func (r *officeReader) margin(label string, lines []string) {
	text := label + ":\n" + strings.Join(lines, "\n")
	if len(lines) == 0 || r.margins[text] {
		return
	}
	if r.margins == nil {
		r.margins = make(map[string]bool)
	}
	r.margins[text] = true
	r.out.block(text, false)
}

// wordStyle is what a paragraph style says of its paragraphs: a heading level from 1, or 0, and
// whether they are list items.
type wordStyle struct {
	heading int
	list    bool
}

// wordStyles reads the paragraph styles by ID. Style IDs follow the language of the author's
// Word, while the names of the built-in styles do not.
func (r *officeReader) wordStyles(name string) (map[string]wordStyle, error) {
	styles := make(map[string]wordStyle)
	part, err := r.part(name)
	if err != nil || part == nil {
		return styles, err
	}
	id := ""
	err = part.each(func(token xmlToken) error {
		start, ok := token, token.kind == xmlStart
		if !ok {
			return nil
		}
		style := styles[id]
		switch string(start.name) {
		case "style":
			id = start.attr("styleId")
			return nil
		case "name":
			name := strings.ToLower(start.attr("val"))
			if level, found := strings.CutPrefix(name, "heading "); found {
				if n, err := strconv.Atoi(level); err == nil && n >= 1 && n <= 9 {
					style.heading = n
				}
			} else if name == "title" {
				style.heading = 1
			}
		case "outlineLvl":
			if n, err := strconv.Atoi(start.attr("val")); err == nil && n >= 0 && n < 9 && style.heading == 0 {
				style.heading = n + 1
			}
		case "numPr":
			style.list = true
		default:
			return nil
		}
		if id != "" {
			styles[id] = style
		}
		return nil
	})
	return styles, err
}

// wordPart reads the paragraphs and tables of the body, or with notes set, of the footnotes or
// endnotes part, where mark tells endnotes from footnotes.
func (r *officeReader) wordPart(part *officeXML, blocks *officeBlocks, styles map[string]wordStyle, notes bool, mark string) error {
	inText := false
	// note is the reference of the open footnote or endnote, whose blocks join into one.
	note := ""
	var noteText []string
	if notes {
		blocks.emit = func(text string, _ bool) { noteText = append(noteText, text) }
		defer func() { blocks.emit = nil }()
	}
	return part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			// Deleted and moved-away text, the copy of a drawing for older readers, and the
			// earlier formatting of a tracked change are not the document's text.
			case "del", "moveFrom", "Fallback", "pPrChange", "rPrChange", "sectPr":
				return part.skip()
			case "footnote", "endnote":
				// Separator lines are notes with a type.
				if kind := token.attr("type"); notes && kind != "" && kind != "normal" {
					return part.skip()
				}
				note, noteText = "[^"+mark+token.attr("id")+"]", nil
			case "p":
				blocks.startParagraph()
			case "pStyle":
				if paragraph := blocks.paragraph(); paragraph != nil {
					style := styles[token.attr("val")]
					paragraph.heading, paragraph.list = style.heading, style.list
				}
			case "outlineLvl":
				if paragraph := blocks.paragraph(); paragraph != nil {
					if n, err := strconv.Atoi(token.attr("val")); err == nil && n >= 0 && n < 9 {
						paragraph.heading = n + 1
					}
				}
			case "numPr":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.list = true
				}
			case "ilvl":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.level, _ = strconv.Atoi(token.attr("val"))
				}
			case "t":
				inText = true
			case "tab":
				blocks.text("\t")
			case "br", "cr":
				blocks.text("\n")
			case "noBreakHyphen":
				blocks.text("-")
			case "footnoteReference":
				blocks.text("[^" + token.attr("id") + "]")
			case "endnoteReference":
				blocks.text("[^e" + token.attr("id") + "]")
			case "tbl":
				blocks.startTable()
			case "tc":
				blocks.startCell()
			}
		case xmlText:
			if inText {
				blocks.bytes(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "t":
				inText = false
			case "p":
				blocks.endParagraph()
			case "tc":
				blocks.endCell()
			case "tr":
				blocks.endRow()
			case "tbl":
				blocks.endTable()
			case "footnote", "endnote":
				if notes && note != "" && len(noteText) > 0 {
					r.out.block(note+": "+strings.Join(noteText, "\n"), false)
				}
				note = ""
			}
		}
		return nil
	})
}
